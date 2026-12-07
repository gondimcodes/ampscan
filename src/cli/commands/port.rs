//! CLI port command implementation
use crate::cli::args::PortCommands;
use crate::db::{models::Port, port_repo, DbConn};
use anyhow::Result;
use colored::Colorize;
use comfy_table::{Cell, Color, Table};

fn build_port_list_table(ports: &[Port]) -> Table {
    let mut table = super::new_cli_table();
    table.set_header(vec![
        Cell::new("ID"),
        Cell::new("Port"),
        Cell::new("Proto"),
        Cell::new("Name"),
        Cell::new("Probe"),
        Cell::new("Enabled"),
        Cell::new("Description"),
    ]);

    for p in ports {
        let status = if p.enabled {
            Cell::new("✓").fg(Color::Green)
        } else {
            Cell::new("✗").fg(Color::Red)
        };
        table.add_row(vec![
            Cell::new(p.id),
            Cell::new(p.port),
            Cell::new(&p.protocol),
            Cell::new(&p.name),
            Cell::new(&p.probe_type),
            status,
            Cell::new(&p.description),
        ]);
    }
    table
}

pub fn cmd_port(db: &DbConn, cmd: &PortCommands) -> Result<()> {
    match cmd {
        PortCommands::List => {
            let ports = port_repo::list_ports(db)?;
            if ports.is_empty() {
                println!("No registered ports.");
                return Ok(());
            }

            let table = build_port_list_table(&ports);
            println!("{}", table);
            println!("Total: {} ports", ports.len());
        }

        PortCommands::Enable { id } => {
            port_repo::toggle_port(db, *id, true)?;
            println!("{} Port ID {} enabled", "✓".green(), id);
        }

        PortCommands::Disable { id } => {
            port_repo::toggle_port(db, *id, false)?;
            println!("{} Port ID {} disabled", "✓".green(), id);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::default_ports::get_default_ports;

    fn visible_width(s: &str) -> usize {
        let mut count = 0;
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for esc in chars.by_ref() {
                    if esc == 'm' {
                        break;
                    }
                }
            } else {
                count += 1;
            }
        }
        count
    }

    #[test]
    fn test_port_list_table_wraps_within_terminal_width() {
        let ports = get_default_ports();
        for width in [100_u16, 120_u16] {
            let mut table = build_port_list_table(&ports);
            table.set_width(width);
            let rendered = table.to_string();

            assert!(rendered.contains("SIP"), "table must render SIP entry");
            assert!(rendered.contains("DB2"), "table must render DB2 entry");
            assert!(
                rendered.contains("DVR-DHCPDiscover"),
                "table must render longest port name intact at width {width}"
            );

            for (idx, line) in rendered.lines().enumerate() {
                let vis = visible_width(line);
                assert!(
                    vis <= width as usize,
                    "line {idx} exceeded terminal width {width} (got {vis}): {line}"
                );
            }
        }
    }
}
