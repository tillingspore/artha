use artha_common::classifier::classify_ip;
use artha_common::IpScope;
use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const MAX_CACHE_ENTRIES: usize = 4_096;
const CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_CONCURRENT_LOOKUPS: usize = 8;

struct CacheEntry {
    hostname: Option<String>,
    resolved_at: Instant,
}

#[derive(Clone)]
pub struct RdnsCache {
    enabled: bool,
    entries: Arc<Mutex<HashMap<String, CacheEntry>>>,
    inflight: Arc<Mutex<HashSet<String>>>,
    semaphore: Arc<Semaphore>,
}

impl RdnsCache {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            entries: Arc::new(Mutex::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashSet::new())),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    }

    pub fn get_cached(&self, ip: &str) -> Option<String> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(ip).and_then(|e| {
            if e.resolved_at.elapsed() <= CACHE_TTL {
                e.hostname.clone()
            } else {
                None
            }
        })
    }

    /// Spawns a non-blocking PTR lookup if enabled, public, uncached, and not inflight.
    /// Calls `on_resolved(ip, hostname)` when a PTR record is found.
    pub fn schedule_lookup<F>(&self, ip: String, on_resolved: F)
    where
        F: FnOnce(String, String) + Send + 'static,
    {
        if !self.enabled {
            return;
        }
        let Ok(addr) = ip.parse::<IpAddr>() else {
            return;
        };
        if classify_ip(addr) != IpScope::Public {
            return;
        }
        {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get(&ip) {
                if entry.resolved_at.elapsed() <= CACHE_TTL {
                    return;
                }
            }
        }
        {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if !inflight.insert(ip.clone()) {
                return;
            }
        }

        let entries = Arc::clone(&self.entries);
        let inflight = Arc::clone(&self.inflight);
        let sem = Arc::clone(&self.semaphore);

        tokio::spawn(async move {
            let Ok(_permit) = sem.acquire().await else {
                inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&ip);
                return;
            };

            let result = tokio::task::spawn_blocking(move || lookup_ptr(addr))
                .await
                .ok()
                .flatten();

            {
                let mut guard = entries.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= MAX_CACHE_ENTRIES {
                    guard.clear();
                }
                guard.insert(
                    ip.clone(),
                    CacheEntry {
                        hostname: result.clone(),
                        resolved_at: Instant::now(),
                    },
                );
            }
            inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&ip);

            if let Some(host) = result {
                on_resolved(ip, host);
            }
        });
    }
}

fn lookup_ptr(addr: IpAddr) -> Option<String> {
    let mut host = [0i8; libc::NI_MAXHOST as usize];
    let rc = match addr {
        IpAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from(v4).to_be(),
            };
            unsafe {
                libc::getnameinfo(
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
        IpAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.octets(),
            };
            unsafe {
                libc::getnameinfo(
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };

    if rc != 0 {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(host.as_ptr()) };
    cstr.to_str()
        .ok()
        .map(|s| s.trim_end_matches('.').to_string())
        .filter(|s| !s.is_empty())
}
