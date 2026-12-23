#[cfg(unix)]
pub fn local_time(secs: i64) -> libc::tm {
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let time = secs as libc::time_t;
        libc::localtime_r(&raw const time, &raw mut tm);
        tm
    }
}

#[cfg(unix)]
pub fn seconds_until_local_hour(secs: i64, hour: i32) -> u64 {
    let mut target = local_time(secs);
    if target.tm_hour >= hour {
        target.tm_mday += 1;
    }
    target.tm_hour = hour;
    target.tm_min = 0;
    target.tm_sec = 0;
    target.tm_isdst = -1;
    let next = unsafe { libc::mktime(&raw mut target) };
    next.saturating_sub(secs).max(1) as u64
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalTime {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    pub tm_mon: i32,
    pub tm_year: i32,
    pub tm_wday: i32,
    pub tm_yday: i32,
    pub tm_isdst: i32,
}

#[cfg(windows)]
unsafe extern "C" {
    fn _localtime64_s(tm: *mut LocalTime, time: *const i64) -> i32;
    fn _mktime64(tm: *mut LocalTime) -> i64;
}

#[cfg(windows)]
pub fn local_time(secs: i64) -> LocalTime {
    let mut tm = LocalTime { tm_mday: 1, tm_year: 70, ..LocalTime::default() };
    let time = secs;
    let _ = unsafe { _localtime64_s(&raw mut tm, &raw const time) };
    tm
}

#[cfg(windows)]
pub fn seconds_until_local_hour(secs: i64, hour: i32) -> u64 {
    let mut target = local_time(secs);
    if target.tm_hour >= hour {
        target.tm_mday += 1;
    }
    target.tm_hour = hour;
    target.tm_min = 0;
    target.tm_sec = 0;
    target.tm_isdst = -1;
    let next = unsafe { _mktime64(&raw mut target) };
    next.saturating_sub(secs).max(1) as u64
}

#[cfg(test)]
#[path = "clock_tests.rs"]
mod tests;
