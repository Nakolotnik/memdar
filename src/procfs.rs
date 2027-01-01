use crate::text::clip;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;

#[derive(Clone)]
pub struct ProcessSample {
    pub pid: u32,
    pub ppid: u32,
    pub parent_comm: String,
    pub comm: String,
    pub cmdline: String,
    pub state: String,
    pub is_zombie: bool,
    pub start_ticks: Option<u64>,
    pub measured_pss: bool,
    pub rss_kb: u64,
    pub pss_kb: u64,
    pub swap_kb: u64,
    pub oom_score: u32,        // 0..1000: риск быть убитым ядром
    pub cgroup_tag: String,    // docker:xxx, sysd:nginx, k8s, host
    pub subtree_pss_kb: u64,   // Суммарная память процесса + всех его потомков
    pub children_count: usize, // Количество дочерних процессов
}

fn read_proc_file(path: &str) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut content = String::new();
    file.read_to_string(&mut content).ok()?;
    Some(content)
}

pub fn read_comm(pid: u32) -> String {
    read_proc_file(&format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "?".to_string())
}

pub fn read_cmdline(pid: u32) -> String {
    let mut file = match File::open(format!("/proc/{pid}/cmdline")) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let parts: Vec<&str> = buf
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .filter_map(|part| std::str::from_utf8(part).ok())
        .collect();

    let joined = parts.join(" ");
    clip(&joined, 150).to_string()
}

pub fn read_status_fields(pid: u32) -> (String, u32, bool, Option<u64>, u64) {
    let mut state = "?".to_string();
    let mut ppid = 0;
    let mut is_zombie = false;
    let mut rss = None;
    let mut swap = 0;

    if let Some(content) = read_proc_file(&format!("/proc/{pid}/status")) {
        for line in content.lines() {
            if line.starts_with("State:") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() > 1 {
                    state = parts[1].to_string();
                    if state.contains('Z') {
                        is_zombie = true;
                    }
                }
            } else if line.starts_with("PPid:") {
                ppid = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            } else if line.starts_with("VmRSS:") {
                rss = line.split_whitespace().nth(1).and_then(|v| v.parse().ok());
            } else if line.starts_with("VmSwap:") {
                swap = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            }
        }
    }
    (state, ppid, is_zombie, rss, swap)
}

pub fn read_pss_kb(pid: u32) -> Option<u64> {
    if let Some(content) = read_proc_file(&format!("/proc/{pid}/smaps_rollup")) {
        for line in content.lines() {
            if line.starts_with("Pss:") {
                return line.split_whitespace().nth(1).and_then(|v| v.parse().ok());
            }
        }
    }
    None
}

pub fn read_oom_score(pid: u32) -> u32 {
    read_proc_file(&format!("/proc/{pid}/oom_score"))
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

pub fn read_cgroup_tag(pid: u32) -> String {
    if let Some(content) = read_proc_file(&format!("/proc/{pid}/cgroup")) {
        for line in content.lines() {
            if line.contains("docker/") {
                if let Some(id) = line.split("docker/").nth(1) {
                    let short_id = &id[..12.min(id.len())];
                    return format!("docker:{short_id}");
                }
            } else if line.contains("kubepods") {
                return "k8s:pod".to_string();
            } else if line.contains("system.slice/") {
                if let Some(svc) = line.split("system.slice/").nth(1) {
                    let name = svc.split('/').next().unwrap_or(svc);
                    return format!("sysd:{}", name.trim_end_matches(".service"));
                }
            }
        }
    }
    "host".to_string()
}

pub fn collect_samples() -> Vec<ProcessSample> {
    let mut raw_samples = Vec::new();
    let proc_dir = match fs::read_dir("/proc") {
        Ok(dir) => dir,
        Err(_) => return raw_samples,
    };

    let mut comm_map: HashMap<u32, String> = HashMap::new();

    for entry in proc_dir.flatten() {
        if let Ok(name) = entry.file_name().into_string() {
            if let Ok(pid) = name.parse::<u32>() {
                let (state, ppid, is_zombie, rss_opt, swap_kb) = read_status_fields(pid);
                let start_ticks = read_proc_file(&format!("/proc/{pid}/stat")).and_then(|s| {
                    s.rsplit_once(')')?
                        .1
                        .split_whitespace()
                        .nth(19)?
                        .parse()
                        .ok()
                });
                let comm = read_comm(pid);
                comm_map.insert(pid, comm.clone());

                let oom_score = read_oom_score(pid);
                let cgroup_tag = read_cgroup_tag(pid);

                if is_zombie {
                    raw_samples.push(ProcessSample {
                        pid,
                        ppid,
                        parent_comm: String::new(),
                        comm,
                        cmdline: "<defunct zombie>".to_string(),
                        state: "Z".to_string(),
                        is_zombie: true,
                        start_ticks,
                        measured_pss: false,
                        rss_kb: 0,
                        pss_kb: 0,
                        swap_kb: 0,
                        oom_score,
                        cgroup_tag,
                        subtree_pss_kb: 0,
                        children_count: 0,
                    });
                    continue;
                }

                if let Some(rss) = rss_opt {
                    let measured = read_pss_kb(pid);
                    let pss = measured.unwrap_or(rss);
                    raw_samples.push(ProcessSample {
                        pid,
                        ppid,
                        parent_comm: String::new(),
                        comm,
                        cmdline: read_cmdline(pid),
                        state,
                        is_zombie: false,
                        start_ticks,
                        measured_pss: measured.is_some(),
                        rss_kb: rss,
                        pss_kb: pss,
                        swap_kb,
                        oom_score,
                        cgroup_tag,
                        subtree_pss_kb: pss,
                        children_count: 0,
                    });
                }
            }
        }
    }

    for s in &mut raw_samples {
        s.parent_comm = comm_map
            .get(&s.ppid)
            .cloned()
            .unwrap_or_else(|| "init/kernel".to_string());
    }

    let mut tree: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut pss_by_pid: HashMap<u32, u64> = HashMap::new();

    for s in &raw_samples {
        tree.entry(s.ppid).or_default().push(s.pid);
        pss_by_pid.insert(s.pid, s.pss_kb);
    }

    fn calculate_subtree(
        pid: u32,
        tree: &HashMap<u32, Vec<u32>>,
        pss_map: &HashMap<u32, u64>,
    ) -> (u64, usize) {
        let mut total_pss = *pss_map.get(&pid).unwrap_or(&0);
        let mut total_children = 0;

        if let Some(children) = tree.get(&pid) {
            total_children += children.len();
            for &child_pid in children {
                let (c_pss, c_count) = calculate_subtree(child_pid, tree, pss_map);
                total_pss += c_pss;
                total_children += c_count;
            }
        }
        (total_pss, total_children)
    }

    for s in &mut raw_samples {
        let (subtree_pss, children_count) = calculate_subtree(s.pid, &tree, &pss_by_pid);
        s.subtree_pss_kb = subtree_pss;
        s.children_count = children_count;
    }

    raw_samples
}
