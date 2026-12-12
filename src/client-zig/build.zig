const std = @import("std");
const Translator = @import("translate_c").Translator;

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // @cImport and b.addTranslateC are gone on Zig master: translate the GIO headers
    // through the official translate-c package in the build graph.
    // The one-line umbrella header is generated here, not committed as a .h file.
    const header = b.addWriteFiles().add("gungnir_c.h", "#include <gio/gio.h>\n#include <glib-unix.h>\n");
    const translate_c = b.dependency("translate_c", .{});
    if (@hasField(std.Io.Terminal, "style")) {
        patchTranslateCTerminal(b, translate_c.artifact("translate-c"));
    }
    const translate: Translator = .init(b, translate_c, .{
        .c_source_file = header,
        .target = target,
        .optimize = optimize,
    });
    // Expose gio-2.0's include paths and macros via pkg-config for C translation.
    const cflags = b.run(&.{ "pkg-config", "--cflags", "gio-2.0" });
    var it = std.mem.tokenizeAny(u8, cflags, " \t\r\n");
    while (it.next()) |flag| {
        if (std.mem.startsWith(u8, flag, "-I")) {
            const dir = if (flag.len > 2) flag[2..] else it.next() orelse continue;
            translate.addSystemIncludePath(.{ .cwd_relative = dir });
        } else if (std.mem.startsWith(u8, flag, "-D")) {
            const def = if (flag.len > 2) flag[2..] else it.next() orelse continue;
            if (std.mem.indexOfScalar(u8, def, '=')) |eq| {
                translate.defineCMacro(def[0..eq], def[eq + 1 ..]);
            } else {
                translate.defineCMacro(def, null);
            }
        }
    }
    const c_mod = translate.mod;

    // The shipped library: no test hooks compiled in.
    const mod = moduleOf(b, target, optimize, c_mod, false);
    const lib = libraryOf(b, mod);
    b.installArtifact(lib);

    const unit_tests = b.addTest(.{ .root_module = mod });
    const run_unit = b.addRunArtifact(unit_tests);

    // Integration test: a child process loads the built .so through GIO from a
    // module dir that contains only this module, with GIO_USE_VFS=gungnir.
    const itest_exe = b.addExecutable(.{
        .name = "gungnir-itest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/itest.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "c", .module = c_mod }},
        }),
    });
    itest_exe.root_module.linkSystemLibrary("gio-2.0", .{});
    itest_exe.bundle_ubsan_rt = false;
    // The integration test loads its own copy, built with the test hooks (vfsfile.zig's
    // read deadline); it is never installed.
    const hooks_lib = libraryOf(b, moduleOf(b, target, optimize, c_mod, true));
    const module_dir = b.addWriteFiles();
    _ = module_dir.addCopyFile(hooks_lib.getEmittedBin(), "libgiogungnir.so");

    // Sockets and test databases live in the repo's .build/tmp (AGENTS.md §3), each itest
    // run in a fresh private (0700) directory of its own that itest.zig creates there.
    const repo_tmp = b.path("../../.build/tmp");
    // The daemon test starts the real gungnird with the test-hooks feature (hung-mount sets
    // GUNGNIR_TEST_FAKE_HUNG_MOUNT, milestone 7), built by cargo into its own target dir,
    // .build/target-hooks: never over the release gungnird in .build/target.
    const cargo_build = b.addSystemCommand(&.{ "cargo", "build", "--release", "--quiet", "--bin", "gungnird", "--features", "test-hooks", "--target-dir", ".build/target-hooks" });
    cargo_build.setCwd(b.path("../.."));
    cargo_build.has_side_effects = true;
    const gungnird_bin = b.path("../../.build/target-hooks/release/gungnird");

    const itest = b.step("itest", "Load libgiogungnir.so through GIO, check GungnirVfs, the daemon handshake and metadata");
    // opt-in: GIO_USE_VFS=gungnir, nothing at the socket: GungnirVfs with local fallback.
    // no-opt-in: without GIO_USE_VFS the module must NOT become the default VFS.
    // daemon: real gungnird, hello + ring pair + ping. hung: a socket that never answers.
    // metadata: real gungnird, set then get keys through the md.zig client (protocol v2).
    // gio-metadata, gio-cli, daemon-stopped: metadata::* through GIO (milestone 6), in
    // process and with the `gio` tool, and with the daemon stopped and restarted.
    // ui-thread: hooks called from the main loop, daemon answering and SIGSTOPped.
    // hung-mount: gungnird with a fake hung mount; the module learns it from the health
    // events and fails GIO calls under it within 100 ms (milestone 7).
    // file-ops: the GungnirFileOp type against gungnird (milestone 8).
    // volmon: the volume monitor with GIO_USE_VOLUME_MONITOR=gungnir (milestone 10).
    // volmon-off: without it the monitor is never active (D-004, BC-HC-F01); no-opt-in
    // checks the same without GIO_USE_VFS.
    // volmon-installed: the module in a dir indexed by gio-querymodules, as installed: 0
    // Gungnir mounts with no env or GIO_USE_VFS only, one per mount point with
    // GIO_USE_VOLUME_MONITOR=gungnir (BC-HC-F01 v2, D-051).
    // Every mode once: its name and whether it starts the test-hooks gungnird.
    const Mode = struct { name: []const u8, daemon: bool = false };
    const modes = [_]Mode{
        .{ .name = "opt-in" },
        .{ .name = "no-opt-in" },
        .{ .name = "daemon", .daemon = true },
        .{ .name = "hung" },
        .{ .name = "metadata", .daemon = true },
        .{ .name = "gio-metadata", .daemon = true },
        .{ .name = "gio-cli", .daemon = true },
        .{ .name = "daemon-stopped", .daemon = true },
        .{ .name = "ui-thread", .daemon = true },
        .{ .name = "hung-mount", .daemon = true },
        .{ .name = "file-ops", .daemon = true },
        .{ .name = "vfs-uris", .daemon = true },
        .{ .name = "volmon" },
        .{ .name = "volmon-off" },
        .{ .name = "volmon-installed" },
        .{ .name = "volmon-signals" },
        .{ .name = "trash-metadata", .daemon = true },
    };
    for (modes) |m| {
        const mode = m.name;
        const run = b.addRunArtifact(itest_exe);
        run.setName(b.fmt("itest {s}", .{mode}));
        run.addDirectoryArg(module_dir.getDirectory());
        run.addArg(mode);
        if (!std.mem.eql(u8, mode, "no-opt-in")) run.addDirectoryArg2(repo_tmp, .{ .make_absolute = true });
        if (m.daemon) {
            run.addFileArg2(gungnird_bin, .{ .make_absolute = true });
            run.step.dependOn(&cargo_build.step);
        }
        run.has_side_effects = true; // talks to sockets: never skip as cached
        run.expectExitCode(0);
        itest.dependOn(&run.step);
    }

    const test_step = b.step("test", "Run unit and integration tests");
    test_step.dependOn(&run_unit.step);
    test_step.dependOn(itest);
}

// The pinned translator and its Aro dependency predate the required terminal style.
// Build patched copies in the cache until both upstream pins support the new API.
fn patchTranslateCTerminal(b: *std.Build, exe: *std.Build.Step.Compile) void {
    const translator = exe.root_module;
    const aro = translator.import_table.get("aro") orelse @panic("translate-c no longer imports aro");
    const translator_sources = patchSource(
        b,
        translator.root_source_file.?.dirname(),
        "main.zig",
        "            .writer = &stderr.interface,",
        "            .writer = &stderr.interface,\n            .style = .reset,",
    );
    const aro_sources = patchSource(
        b,
        aro.root_source_file.?.dirname(),
        "aro/Diagnostics.zig",
        "            msg.write(.{ .mode = mode, .writer = terminal.writer }, d.details) catch {",
        "            msg.write(.{ .mode = mode, .writer = terminal.writer, .style = terminal.style }, d.details) catch {",
    );
    translator.root_source_file = translator_sources.path(b, "main.zig");
    aro.root_source_file = aro_sources.path(b, "aro.zig");
    translator_sources.addStepDependencies(&exe.step);
    aro_sources.addStepDependencies(&exe.step);
}

fn patchSource(b: *std.Build, dir: std.Build.LazyPath, file: []const u8, before: []const u8, after: []const u8) std.Build.LazyPath {
    const patch = b.addSystemCommand(&.{
        "awk", "-v", b.fmt("before={s}", .{before}), "-v", b.fmt("after={s}", .{after}),
        \\$0 == before { $0 = after; matches++ }
        \\{ print }
        \\END {
        \\    if (matches == 1) exit 0
        \\    print FILENAME ": terminal initializer changed; review the Zig compatibility patch" > "/dev/stderr"
        \\    exit 1
        \\}
        ,
    });
    patch.addFileArg(dir.path(b, file));
    const sources = b.addWriteFiles();
    const patched_dir = sources.addCopyDirectory(dir, "src", .{ .exclude_extensions = &.{std.fs.path.basename(file)} });
    _ = sources.addCopyFile(patch.captureStdOut(.{}), b.pathJoin(&.{ "src", file }));
    return patched_dir;
}

/// The GIO module's root module; `test_hooks` compiles in the integration test's hooks.
fn moduleOf(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, c_mod: *std.Build.Module, test_hooks: bool) *std.Build.Module {
    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addImport("c", c_mod);
    mod.linkSystemLibrary("gio-2.0", .{});
    // The wire protocol table both sides test against (proto.zig, and the daemon's proto.rs).
    mod.addAnonymousImport("wire.txt", .{ .root_source_file = b.path("../../protocol/wire.txt") });
    const options = b.addOptions();
    options.addOption(bool, "test_hooks", test_hooks);
    mod.addOptions("build_options", options);
    return mod;
}

fn libraryOf(b: *std.Build, mod: *std.Build.Module) *std.Build.Step.Compile {
    const lib = b.addLibrary(.{
        .name = "giogungnir", // -> libgiogungnir.so
        .linkage = .dynamic,
        .root_module = mod,
    });
    // No C sources are compiled, so the UBSan runtime is dead weight; bundling it
    // also exports ~34 weak __ubsan_handle_* symbols from a library dlopen()ed into GTK hosts.
    lib.bundle_ubsan_rt = false;
    return lib;
}
