use serde::Serialize;

#[derive(Serialize)]
pub struct MazeRow {
    pub id: String,
    pub units: u32,
    pub checksum: String,
}

#[derive(Serialize)]
pub struct MazePage {
    pub status: &'static str,
    pub message: &'static str,
    pub data: Vec<MazeRow>,
    pub next_cursor: String,
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash: u32 = 0x811c9dc5;
    for b in input.as_bytes() {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x01000193);
    }
    format!("{hash:08x}")
}

pub fn build_maze_page(seed: &str, cursor: Option<&str>) -> MazePage {
    let cur = cursor.unwrap_or("root");
    let base = format!("{seed}:{cur}");
    let next_token = fnv1a_hex(&format!("{base}:next"));

    let data = (0..12)
        .map(|i| {
            let units_seed = u32::from_str_radix(&fnv1a_hex(&format!("{base}:{i}")), 16)
                .unwrap_or(0);
            MazeRow {
                id: format!("bin-{i}"),
                units: units_seed % 997,
                checksum: fnv1a_hex(&format!("{base}:row:{i}")),
            }
        })
        .collect();

    MazePage {
        status: "pending_verification",
        message: "Reconcile the following inventory extent to unlock the next page.",
        data,
        next_cursor: format!("/api/v1/internal/audit?cursor={next_token}"),
    }
}