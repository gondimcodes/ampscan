//! CLI subcommand implementations
pub mod init;
pub mod port;
pub mod prefix;
pub mod scan;
pub mod user;

use comfy_table::{modifiers::UTF8_ROUND_CORNERS, presets::UTF8_FULL, ContentArrangement, Table};

pub use init::cmd_init;
pub use port::cmd_port;
pub use prefix::cmd_prefix;
pub use scan::cmd_scan;
pub use user::cmd_user;

/// Create a styled CLI table with dynamic word-wrapping to prevent terminal overflow.
pub(crate) fn new_cli_table() -> Table {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_content_arrangement(ContentArrangement::Dynamic);
    table
}
