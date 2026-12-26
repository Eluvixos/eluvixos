import type { DesiredState, K3sConfig } from '../../schemas/index.js';
import { isValidDevice } from '../../util/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import { haEffectiveRole, haPrimaryPeerAddress } from '../ha/topology.js';

export interface CompiledK3s {
  k3sConfigYaml: string;
  openEbsManifestYaml: string;
  workloadsManifestYaml: string;
  ciliumManifestYaml?: string;
  serviceLbManifestYaml?: string;
}

export function compileK3s(state: DesiredState, joinToken?: string): CompiledK3s {
  const k3s: K3sConfig = state.k3s ?? {
    enabled: false,
    profile: 'standard',
    role: 'server',
    clusterCidr: '10.42.0.0/16',
    serviceCidr: '10.43.0.0/16',
    nodeIpInterface: 'lan',
    cniPlugin: 'flannel',
    flannelBackend: 'wireguard-native',
    ciliumKubeProxyReplacement: true,
    ciliumHubbleEnabled: true,
    haTopology: 'embedded-etcd',
    disableTraefik: false,
    disableServiceLb: false,
    disableLocalStorage: false,
    disableMetricsServer: false,
    zfsArcMaxMb: 0,
    autoJoinHaPeer: true,
    enableUserNamespaces: true,
    bpfTokenProfiles: [],
    openEbs: {
      enabled: true,
      zfsLocalPvEnabled: true,
      zfsLocalPvPool: 'tank',
      zfsCompression: 'lz4',
      replicatedStorageEnabled: false,
      mayastorReady: false,
      defaultReplicaCount: 2,
      replicatedBackingPool: 'tank/openebs-replicated',
    },
    workloads: [],
  };

  const isBarebones = k3s.profile === 'barebones-storage';

  const effectiveRole = haEffectiveRole(state.ha);
  const effectivePeer = haPrimaryPeerAddress(state.ha);
  const hasHaPeer = Boolean(state.ha?.enabled && effectivePeer);

  const isSecondaryJoin =
    hasHaPeer &&
    effectiveRole === 'backup' &&
    k3s.autoJoinHaPeer !== false;

  const isHaCluster = Boolean(hasHaPeer && k3s.autoJoinHaPeer !== false);
  const haTopology = k3s.haTopology || 'embedded-etcd';
  const datastore =
    k3s.datastore ??
    ((isBarebones && !hasHaPeer) || (isHaCluster && haTopology === 'single-server-ha-agent') ? 'sqlite' : 'etcd');
  const nodeRole =
    k3s.role === 'agent' ||
    (isSecondaryJoin && (haTopology === 'single-server-ha-agent' || datastore === 'sqlite'))
      ? 'agent'
      : 'server';

  const yamlStr = (v: unknown): string =>
    JSON.stringify(String(v ?? '').replace(/[\r\n\0]/g, '').trim());
  const sanitizeK8sToken = (v: string): string =>
    v.replace(/[^a-z0-9-.]/gi, '-').toLowerCase() || 'default';

  const firstVrrpVip =
    state.ha?.vrrpInstances?.flatMap((vi) => vi.virtualIps ?? []).find((v) => Boolean(v && v.trim())) ||
    state.virtualIps?.[0]?.ip ||
    '';
  const cleanHaVip = firstVrrpVip.split('/')[0]?.trim() || '';
  const haJoinHost = cleanHaVip || effectivePeer;
  const formattedPeer = haJoinHost
    ? haJoinHost.includes(':') && !haJoinHost.startsWith('[')
      ? `[${haJoinHost}]`
      : haJoinHost
    : '';
  const haPeerUrl = formattedPeer ? `https://${formattedPeer.replace(/[\r\n\0"\\]/g, '')}:6443` : '';
  const safeServerUrl = k3s.serverUrl ? String(k3s.serverUrl).replace(/[\r\n\0]/g, '').trim() : '';
  const safeJoinToken = joinToken ? String(joinToken).replace(/[\r\n\0]/g, '').trim() : '';

  const useCilium = k3s.cniPlugin === 'cilium-ebpf';
  const effectiveFlannel = useCilium ? 'none' : k3s.flannelBackend;

  // Resolve flannel-iface / node-ip: prefer the configured nodeIpInterface ('lan' by default),
  // falling back to the first enabled host interface on 1-NIC or Host-Mode nodes
  // where only 'wan' (eth0) exists.
  const ifaceObj =
    state.interfaces.find((i) => i.enabled && i.name === k3s.nodeIpInterface && isValidDevice(i.device)) ||
    state.interfaces.find((i) => i.name === k3s.nodeIpInterface && isValidDevice(i.device)) ||
    state.interfaces.find((i) => i.enabled && isValidDevice(i.device));
  let primaryNodeIp = '';
  if (isValidDevice(ifaceObj?.device)) {
    const nodeIp = (ifaceObj!.ipv4Address || (ifaceObj as { address?: string }).address || '').split('/')[0];
    if (nodeIp) {
      primaryNodeIp = nodeIp;
    }
  }

  const kubeletArgs: string[] = [];
  if (k3s.enableUserNamespaces || (k3s.bpfTokenProfiles && k3s.bpfTokenProfiles.some((p) => p.enabled))) {
    kubeletArgs.push('feature-gates=UserNamespacesSupport=true');
  }
  const effectiveEvictionHard =
    k3s.kubeletEvictionHard ?? 'memory.available<200Mi,nodefs.available<5%,imagefs.available<10%';
  if (effectiveEvictionHard) {
    const safeEviction = String(effectiveEvictionHard).replace(/[\r\n"]/g, '').trim();
    if (safeEviction) {
      kubeletArgs.push(`eviction-hard=${safeEviction}`);
    }
  }
  kubeletArgs.push('image-gc-high-threshold=85');
  kubeletArgs.push('image-gc-low-threshold=75');

  // Note: kubelet forbids `node-role.kubernetes.io/*` in `--node-labels`
  // (applied post-registration via Kubernetes Node API in axonwalld instead).
  const nodeLabels: string[] = isBarebones
    ? [
        'axonwall.io/role=k3s-storage',
        'svccontroller.k3s.cattle.io/enablelb=false',
      ]
    : [
        'axonwall.io/role=edge',
        'svccontroller.k3s.cattle.io/enablelb=true',
      ];

  if (nodeRole === 'agent') {
    const agentLines: string[] = ['# EluvixOS Auto-Generated K3s Agent Configuration'];
    const targetServerUrl = safeServerUrl || haPeerUrl;
    if (targetServerUrl) {
      agentLines.push(`server: ${yamlStr(targetServerUrl)}`);
    }
    if (safeJoinToken) {
      agentLines.push(`token: ${yamlStr(safeJoinToken)}`);
    } else {
      agentLines.push(`token-file: "/var/lib/eluvixos/k3s-join.token"`);
    }
    if (isValidDevice(ifaceObj?.device)) {
      if (!useCilium) {
        agentLines.push(`flannel-iface: ${yamlStr(ifaceObj!.device)}`);
      }
      if (primaryNodeIp) {
        agentLines.push(`node-ip: ${yamlStr(primaryNodeIp)}`);
      }
    }
    agentLines.push('node-label:');
    for (const lbl of nodeLabels) {
      agentLines.push(`  - ${yamlStr(lbl)}`);
    }
    if (kubeletArgs.length > 0) {
      agentLines.push('kubelet-arg:');
      for (const arg of kubeletArgs) {
        agentLines.push(`  - ${yamlStr(arg)}`);
      }
    }
    agentLines.push('');

    return {
      k3sConfigYaml: agentLines.join('\n'),
      openEbsManifestYaml: '',
      workloadsManifestYaml: '',
    };
  }

  const tlsSans = new Set<string>(['127.0.0.1', 'localhost']);
  if (effectivePeer) {
    const cleanPeerSan = effectivePeer.split('/')[0]?.replace(/[\r\n\0"\\[\]]/g, '').trim();
    if (cleanPeerSan) tlsSans.add(cleanPeerSan);
  }
  for (const iface of state.interfaces ?? []) {
    const cleanIp = (iface.ipv4Address || (iface as { address?: string }).address || '').split('/')[0];
    if (cleanIp) tlsSans.add(cleanIp);
  }
  for (const vip of state.virtualIps ?? []) {
    const cleanIp = vip.ip.split('/')[0];
    if (cleanIp) tlsSans.add(cleanIp);
  }
  for (const vi of state.ha?.vrrpInstances ?? []) {
    for (const rawVip of vi.virtualIps ?? []) {
      const cleanIp = rawVip.split('/')[0];
      if (cleanIp) tlsSans.add(cleanIp);
    }
  }

  const configLines: string[] = [
    '# EluvixOS Auto-Generated K3s Control Plane Configuration',
    `write-kubeconfig-mode: "0600"`,
    `cluster-cidr: ${yamlStr(k3s.clusterCidr)}`,
    `service-cidr: ${yamlStr(k3s.serviceCidr)}`,
    `flannel-backend: ${yamlStr(effectiveFlannel)}`,
  ];

  if (useCilium) {
    configLines.push('disable-network-policy: true');
    if (k3s.ciliumKubeProxyReplacement !== false) {
      configLines.push('disable-kube-proxy: true');
    }
  }

  if (isValidDevice(ifaceObj?.device)) {
    if (!useCilium) {
      configLines.push(`flannel-iface: ${yamlStr(ifaceObj!.device)}`);
    }
    if (primaryNodeIp) {
      configLines.push(`node-ip: ${yamlStr(primaryNodeIp)}`);
    }
  }

  if (haTopology === 'external-datastore' && k3s.externalDatastoreEndpoint) {
    configLines.push(`datastore-endpoint: ${yamlStr(k3s.externalDatastoreEndpoint)}`);
  } else if (safeServerUrl || (isSecondaryJoin && haPeerUrl)) {
    configLines.push(`server: ${yamlStr(safeServerUrl || haPeerUrl)}`);
    if (safeJoinToken) {
      configLines.push(`token: ${yamlStr(safeJoinToken)}`);
    } else {
      configLines.push(`token-file: "/var/lib/eluvixos/k3s-join.token"`);
    }
  } else if (datastore === 'etcd' && haTopology !== 'single-server-ha-agent') {
    configLines.push('cluster-init: true');
  }

  const defaultZfsPool = isBarebones ? 'tank/k8s' : 'tank';
  const zfsPool = k3s.openEbs?.zfsLocalPvPool || defaultZfsPool;
  const zfsCompression = k3s.openEbs?.zfsCompression || 'lz4';
  const zfsLocalPvEnabled = k3s.openEbs?.zfsLocalPvEnabled ?? true;
  const replicatedStorageEnabled = k3s.openEbs?.replicatedStorageEnabled ?? false;
  const replicaCount = state.ha?.enabled ? (k3s.openEbs?.defaultReplicaCount ?? 2) : 1;
  const mayastorDefault = Boolean(replicatedStorageEnabled && k3s.openEbs?.mayastorReady && replicaCount >= 2);

  // Enforce identical cluster-wide --disable flags across all control-plane server nodes;
  // use svccontroller.k3s.cattle.io/enablelb node labels for ServiceLB placement instead of per-node --disable servicelb.
  const disabledAddons: string[] = [];
  if (k3s.disableTraefik) {
    disabledAddons.push('traefik');
  }
  if (k3s.disableServiceLb || useCilium) {
    disabledAddons.push('servicelb');
  }
  if (k3s.disableLocalStorage || zfsLocalPvEnabled) {
    disabledAddons.push('local-storage');
  }
  if (k3s.disableMetricsServer) {
    disabledAddons.push('metrics-server');
  }
  if (disabledAddons.length > 0) {
    configLines.push('disable:');
    for (const comp of disabledAddons) {
      configLines.push(`  - ${comp}`);
    }
  }
  configLines.push('node-label:');
  for (const lbl of nodeLabels) {
    configLines.push(`  - ${yamlStr(lbl)}`);
  }

  if (k3s.etcdSnapshots?.enabled && haTopology === 'embedded-etcd' && datastore === 'etcd') {
    const snapCron = k3s.etcdSnapshots.scheduleCron || '0 */6 * * *';
    const snapDir = k3s.etcdSnapshots.snapshotDir || '/var/lib/rancher/k3s/server/db/snapshots';
    const retention = Number.isInteger(k3s.etcdSnapshots.retention) ? k3s.etcdSnapshots.retention : 14;
    configLines.push(`etcd-snapshot-schedule-cron: ${yamlStr(snapCron)}`);
    configLines.push(`etcd-snapshot-retention: ${retention}`);
    configLines.push(`etcd-snapshot-dir: ${yamlStr(snapDir)}`);
    if (k3s.etcdSnapshots.s3Enabled && k3s.etcdSnapshots.s3Bucket) {
      configLines.push('etcd-s3: true');
      configLines.push(`etcd-s3-bucket: ${yamlStr(k3s.etcdSnapshots.s3Bucket)}`);
      configLines.push(`etcd-s3-region: ${yamlStr(k3s.etcdSnapshots.s3Region || 'us-east-1')}`);
      if (k3s.etcdSnapshots.s3Endpoint) {
        configLines.push(`etcd-s3-endpoint: ${yamlStr(k3s.etcdSnapshots.s3Endpoint)}`);
      }
    }
  }

  if (kubeletArgs.length > 0) {
    configLines.push('kubelet-arg:');
    for (const arg of kubeletArgs) {
      configLines.push(`  - ${yamlStr(arg)}`);
    }
  }

  configLines.push('tls-san:');
  for (const san of tlsSans) {
    configLines.push(`  - ${yamlStr(san)}`);
  }
  configLines.push('');

  const openEbsDocs: string[] = [];

  if (zfsLocalPvEnabled || replicatedStorageEnabled) {
    openEbsDocs.push(
      [
        replicatedStorageEnabled
          ? '# EluvixOS Auto-Generated OpenEBS StorageClasses (ZFS-LocalPV + Replicated HA)'
          : '# EluvixOS Auto-Generated OpenEBS StorageClasses (ZFS-LocalPV)',
        'apiVersion: v1',
        'kind: Namespace',
        'metadata:',
        '  name: openebs',
      ].join('\n'),
    );
  }

  if (zfsLocalPvEnabled) {
    openEbsDocs.push(
      [
        'apiVersion: storage.k8s.io/v1',
        'kind: StorageClass',
        'metadata:',
        '  name: axonwall-zfs-local',
        '  annotations:',
        `    storageclass.kubernetes.io/is-default-class: "${mayastorDefault ? 'false' : 'true'}"`,
        'provisioner: zfs.csi.openebs.io',
        'allowVolumeExpansion: true',
        'parameters:',
        '  fstype: "zfs"',
        `  compression: ${yamlStr(zfsCompression)}`,
        '  dedup: "off"',
        '  recordsize: "128k"',
        `  poolname: ${yamlStr(zfsPool)}`,
        'reclaimPolicy: Retain',
        'volumeBindingMode: WaitForFirstConsumer',
      ].join('\n'),
    );
  }

  if (replicatedStorageEnabled) {
    openEbsDocs.push(
      [
        'apiVersion: storage.k8s.io/v1',
        'kind: StorageClass',
        'metadata:',
        '  name: axonwall-replicated-ha',
        '  annotations:',
        `    storageclass.kubernetes.io/is-default-class: "${mayastorDefault ? 'true' : 'false'}"`,
        'provisioner: io.openebs.csi-mayastor',
        'allowVolumeExpansion: true',
        'parameters:',
        '  protocol: "nvmf"',
        '  ioTimeout: "30"',
        `  repl: "${replicaCount}"`,
        `  backingZfsPool: ${yamlStr(k3s.openEbs?.replicatedBackingPool || `${zfsPool}/openebs-replicated`)}`,
        'reclaimPolicy: Retain',
        'volumeBindingMode: Immediate',
      ].join('\n'),
    );
  }

  const openEbsManifestYaml = openEbsDocs.length > 0 ? openEbsDocs.join('\n---\n') + '\n' : '';

  const sanitizeK8sId = (v: string) => sanitizeK8sToken(v);

  const workloadDocs: string[] = [];
  for (const wl of k3s.workloads ?? []) {
    if (!wl.enabled) continue;
    const safeName = sanitizeK8sId(wl.name);
    const ns = sanitizeK8sId(wl.namespace || 'default');
    const safeSc = sanitizeK8sId(wl.storageClass);

    if (wl.storageClass !== 'none') {
      workloadDocs.push(
        [
          'apiVersion: v1',
          'kind: PersistentVolumeClaim',
          'metadata:',
          `  name: ${safeName}-pvc`,
          `  namespace: ${ns}`,
          'spec:',
          '  accessModes:',
          '    - ReadWriteOnce',
          `  storageClassName: ${safeSc}`,
          '  resources:',
          '    requests:',
          `      storage: ${wl.storageSizeGb}Gi`,
        ].join('\n'),
      );
    }

    const volumeMountLines: string[] = [];
    const volumeLines: string[] = [];
    if (wl.storageClass !== 'none') {
      volumeMountLines.push(
        `            - name: data`,
        `              mountPath: ${yamlStr(wl.mountPath)}`,
      );
      volumeLines.push(
        '        - name: data',
        '          persistentVolumeClaim:',
        `            claimName: ${safeName}-pvc`,
      );
    }

    const deployLines = [
      'apiVersion: apps/v1',
      'kind: Deployment',
      'metadata:',
      `  name: ${safeName}`,
      `  namespace: ${ns}`,
      'spec:',
      `  replicas: ${wl.replicas}`,
      '  selector:',
      '    matchLabels:',
      `      app: ${safeName}`,
      '  template:',
      '    metadata:',
      '      labels:',
      `        app: ${safeName}`,
      '    spec:',
    ];

    if (wl.bpfTokenProfileId) {
      deployLines.push(
        '      hostUsers: false',
        '      securityContext:',
        '        seccompProfile:',
        '          type: RuntimeDefault',
      );
    }

    deployLines.push(
      '      containers:',
      `        - name: ${safeName}`,
      `          image: ${yamlStr(wl.image)}`,
      '          ports:',
      `            - containerPort: ${wl.port}`,
    );

    if (wl.bpfTokenProfileId) {
      const safeProfId = sanitizeK8sId(wl.bpfTokenProfileId);
      deployLines.push(
        '          env:',
        '            - name: LIBBPF_BPF_TOKEN_PATH',
        '              value: /sys/fs/bpf',
        '          securityContext:',
        '            allowPrivilegeEscalation: false',
        '            capabilities:',
        '              drop: ["ALL"]',
        '              add: ["BPF", "NET_ADMIN"]',
      );
      volumeMountLines.push(
        '            - name: bpf-token-bpffs',
        '              mountPath: /sys/fs/bpf',
        '              readOnly: true',
      );
      volumeLines.push(
        '        - name: bpf-token-bpffs',
        '          hostPath:',
        `            path: /run/eluvixos/bpffs-tokens/${safeProfId}`,
        '            type: Directory',
      );
    }

    if (volumeMountLines.length > 0) {
      deployLines.push('          volumeMounts:', ...volumeMountLines);
    }
    if (volumeLines.length > 0) {
      deployLines.push('      volumes:', ...volumeLines);
    }

    workloadDocs.push(deployLines.join('\n'));

    // Service for every enabled workload
    const svcType = wl.serviceType || 'ClusterIP';
    workloadDocs.push(
      [
        'apiVersion: v1',
        'kind: Service',
        'metadata:',
        `  name: ${safeName}`,
        `  namespace: ${ns}`,
        'spec:',
        `  type: ${svcType}`,
        '  selector:',
        `    app: ${safeName}`,
        '  ports:',
        `    - name: http`,
        '      protocol: TCP',
        `      port: ${wl.port}`,
        `      targetPort: ${wl.port}`,
      ].join('\n'),
    );

    if (wl.ingressHostname) {
      const safeHost = String(wl.ingressHostname).replace(/[\r\n\0]/g, '').replace(/[^a-zA-Z0-9.-]/g, '');
      if (safeHost) {
        workloadDocs.push(
          [
            'apiVersion: networking.k8s.io/v1',
            'kind: Ingress',
            'metadata:',
            `  name: ${safeName}-ingress`,
            `  namespace: ${ns}`,
            '  annotations:',
            '    axonwall.io/auto-unbound-dns: "true"',
            'spec:',
            '  rules:',
            `    - host: ${yamlStr(safeHost)}`,
            '      http:',
            '        paths:',
            '          - path: /',
            '            pathType: Prefix',
            '            backend:',
            '              service:',
            `                name: ${safeName}`,
            '                port:',
            `                  number: ${wl.port}`,
          ].join('\n'),
        );
      }
    }
  }

  const frrBgpActive = Boolean(isPluginEnabled('frr-routing', state) && state.frr?.enabled && state.frr?.bgp?.enabled);
  let ciliumManifestYaml: string | undefined;
  if (useCilium) {
    const k8sHost = primaryNodeIp || '127.0.0.1';
    ciliumManifestYaml = [
      '# EluvixOS Auto-Generated Cilium eBPF CNI + Kube-Proxy Replacement Manifest',
      'apiVersion: helm.cattle.io/v1',
      'kind: HelmChart',
      'metadata:',
      '  name: cilium',
      '  namespace: kube-system',
      'spec:',
      '  repo: https://helm.cilium.io/',
      '  chart: cilium',
      '  targetNamespace: kube-system',
      '  valuesContent: |-',
      `    kubeProxyReplacement: "${k3s.ciliumKubeProxyReplacement !== false ? 'true' : 'false'}"`,
      `    k8sServiceHost: ${yamlStr(k8sHost)}`,
      '    k8sServicePort: 6443',
      '    bpf:',
      '      masquerade: true',
      '    ipam:',
      '      operator:',
      `        clusterPoolIPv4PodCIDRList: [${yamlStr(k3s.clusterCidr)}]`,
      '    l2announcements:',
      '      enabled: true',
      '    bgpControlPlane:',
      `      enabled: ${frrBgpActive}`,
      '    hubble:',
      `      enabled: ${k3s.ciliumHubbleEnabled !== false}`,
      '      relay:',
      `        enabled: ${k3s.ciliumHubbleEnabled !== false}`,
      '',
    ].join('\n');
  }

  let serviceLbManifestYaml: string | undefined;
  const lbPools = k3s.serviceLbPools ?? [];
  if (useCilium && lbPools.length > 0) {
    const lbDocs: string[] = ['# EluvixOS Bare-Metal LoadBalancer IP Pools (Cilium LB-IPAM + FRR BGP / L2 ARP)'];
    for (const pool of lbPools) {
      const safePoolName = sanitizeK8sId(pool.name);
      lbDocs.push(
        [
          'apiVersion: cilium.io/v2alpha1',
          'kind: CiliumLoadBalancerIPPool',
          'metadata:',
          `  name: ${safePoolName}`,
          'spec:',
          '  blocks:',
          `    - cidr: ${yamlStr(pool.cidr)}`,
          `  disabled: ${!pool.autoAssign}`,
        ].join('\n'),
      );
      if (pool.mode === 'l2-arp' || pool.mode === 'both') {
        lbDocs.push(
          [
            'apiVersion: cilium.io/v2alpha1',
            'kind: CiliumL2AnnouncementPolicy',
            'metadata:',
            `  name: ${safePoolName}-l2`,
            'spec:',
            '  externalIPs: true',
            '  loadBalancerIPs: true',
          ].join('\n'),
        );
      }
      if ((pool.mode === 'bgp' || pool.mode === 'both') && frrBgpActive && state.frr?.bgp) {
        lbDocs.push(
          [
            'apiVersion: cilium.io/v2alpha1',
            'kind: CiliumBGPPeeringPolicy',
            'metadata:',
            `  name: ${safePoolName}-bgp`,
            'spec:',
            '  virtualRouters:',
            `    - localASN: ${state.frr.bgp.asNumber}`,
            '      exportPodCIDR: true',
            '      serviceSelector:',
            '        matchExpressions:',
            '          - key: somekey',
            '            operator: NotIn',
            '            values: ["never-used-value"]',
            '      neighbors:',
            `        - peerAddress: "127.0.0.1/32"`,
            `          peerASN: ${state.frr.bgp.asNumber}`,
          ].join('\n'),
        );
      }
    }
    serviceLbManifestYaml = lbDocs.join('\n---\n') + '\n';
  }

  return {
    k3sConfigYaml: configLines.join('\n'),
    openEbsManifestYaml,
    workloadsManifestYaml: workloadDocs.join('\n---\n'),
    ...(ciliumManifestYaml ? { ciliumManifestYaml } : {}),
    ...(serviceLbManifestYaml ? { serviceLbManifestYaml } : {}),
  };
}
