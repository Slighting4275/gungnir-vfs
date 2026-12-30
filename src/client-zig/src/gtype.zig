//! Shared defaults for GObject class registration in the GIO module.
const c = @import("c");

pub fn typeInfo(
    comptime Class: type,
    comptime Instance: type,
    class_init: c.GClassInitFunc,
    class_finalize: c.GClassFinalizeFunc,
    instance_init: c.GInstanceInitFunc,
) c.GTypeInfo {
    return .{
        .class_size = @sizeOf(Class),
        .base_init = null,
        .base_finalize = null,
        .class_init = class_init,
        .class_finalize = class_finalize,
        .class_data = null,
        .instance_size = @sizeOf(Instance),
        .n_preallocs = 0,
        .instance_init = instance_init,
        .value_table = null,
    };
}
