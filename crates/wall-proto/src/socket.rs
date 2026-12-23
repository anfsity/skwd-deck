use std::env;
use std::path::PathBuf;

pub fn socket_path() -> PathBuf {
    let runtime_dir = env::var("XDG_RUNTIME_DIR").map_or_else(
        |_| {
            #[cfg(unix)]
            {
                PathBuf::from("/tmp")
            }
            #[cfg(not(unix))]
            {
                env::temp_dir()
            }
        },
        PathBuf::from,
    );
    runtime_dir.join("skwd-wall-v2").join("wall.sock")
}

pub fn resolve_socket() -> PathBuf {
    env::var_os("SKWD_WALL_V2_SOCK").map_or_else(socket_path, PathBuf::from)
}

#[cfg(test)]
#[path = "socket_tests.rs"]
mod tests;
