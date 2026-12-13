package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-strip -target bpfel -cc clang -type xdp_drop_event -type xdp_runtime_cfg -type xdp_rb_rate_state FlowTracker flow_tracker.c -- -mcpu=v3 -I/usr/include/bpf -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-strip -target bpfel -cc clang -type lsm_exe_id -type lsm_event LsmGuard lsm_guard.c -- -mcpu=v3 -I/usr/include/bpf -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-strip -target amd64,arm64 -cc clang -type harvester_ring_event -type harvester_runtime_cfg -type harvester_counters_val -type harvester_watch_entry ThreatHarvester threat_harvester.c -- -mcpu=v3 -I. -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
//go:generate bash ./rust_l7_guard/build.sh
