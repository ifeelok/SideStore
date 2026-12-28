//
//  ConnectionConfig.swift
//  SideStore
//
//  Created by Magesh K on 02/03/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import SwiftUI
import Combine
import Darwin

final class ConnectionConfig: ObservableObject {
    static let shared = ConnectionConfig()

    private init() {
        // 若上次会话已开启 self-direct，启动时就拉起周期重扫（didSet 初次赋值不触发）
        restartSelfDirectWatcher()
    }

    // yeah we dont use default coz we expect auto discovery to find it
    private static var defaultOverrideIP: String { "" }     
    private static var defaultRemoteServerIP: String { AppConstants.Connection.defaultRemoteServerIP }
    private static var defaultWireGuardServerHost: String { AppConstants.Proxy.address }
    private static var defaultWireGuardServerPort: UInt16 { AppConstants.Proxy.defaultPort }

    @Published var tunnelIfaceIp: String?
    @Published var tunnelIfaceSubnetMask: String?
    @Published var tunnelPeerIp: String?
    @Published var tunnelPeerSubnetMask: String?
    @Published var tunnelPeerReachable: Bool = false
    @Published var overrideTunnelPeerIp: String = overrideIPStorage {
        didSet { Self.overrideIPStorage = overrideTunnelPeerIp }
    }
    @Published var overrideTunnelPeerReachable: Bool = false

    @Published var remoteServerIp: String = remoteServerIPStorage {
        didSet { Self.remoteServerIPStorage = remoteServerIp }
    }
    @Published var remotePeerIp: String?
    @Published var remoteReachable: Bool = false

    @Published var useLocalVPN: Bool = useLocalVPNStorage {
        didSet { Self.useLocalVPNStorage = useLocalVPN; restartSelfDirectWatcher() }
    }

    // [self-direct] 本机直连：Remote Server 模式下自动用 ::ffff:<本机 en0/热点 IPv4> 作为 lockdown endpoint，
    // 免去手填、换网自动跟随。仅在 !useLocalVPN 时生效。
    @Published var useSelfDirect: Bool = useSelfDirectStorage {
        didSet { Self.useSelfDirectStorage = useSelfDirect; restartSelfDirectWatcher() }
    }

    @Published var wireguardServerHost: String = wireguardServerHostStorage {
        didSet { Self.wireguardServerHostStorage = wireguardServerHost }
    }

    @Published var wireguardServerPort: UInt16 = wireguardServerPortStorage {
        didSet { Self.wireguardServerPortStorage = wireguardServerPort }
    }

    private static var overrideIPStorage: String {
        get { UserDefaults.standard.tunnelOverridePeerIp ?? defaultOverrideIP }
        set { UserDefaults.standard.tunnelOverridePeerIp = newValue }
    }

    private static var remoteServerIPStorage: String {
        get { UserDefaults.standard.remoteServerIp ?? defaultRemoteServerIP }
        set { UserDefaults.standard.remoteServerIp = newValue }
    }

    private static var useLocalVPNStorage: Bool {
        get { UserDefaults.standard.useLocalVPN }
        set { UserDefaults.standard.useLocalVPN = newValue }
    }

    private static var useSelfDirectStorage: Bool {
        get { UserDefaults.standard.useSelfDirect }
        set { UserDefaults.standard.useSelfDirect = newValue }
    }

    private static var wireguardServerHostStorage: String {
        get { UserDefaults.standard.wireGuardServerHost ?? defaultWireGuardServerHost }
        set { UserDefaults.standard.wireGuardServerHost = newValue }
    }

    private static var wireguardServerPortStorage: UInt16 {
        get { UserDefaults.standard.wireGuardServerPort ?? defaultWireGuardServerPort }
        set { UserDefaults.standard.wireGuardServerPort = newValue }
    }

    var tunnelPeerActive: ActiveState { tunnelPeerReachable ? .yes : .no }
    var overrideTunnelPeerActive: ActiveState { overrideTunnelPeerReachable ? .yes : .no }
    var remoteActive: ActiveState { remoteReachable ? .yes : .no }

    var formattedTunnelIface: String? {
        guard let ip = tunnelIfaceIp, !ip.isEmpty else { return nil }
        if let mask = tunnelIfaceSubnetMask, let cidr = Self.cidrPrefix(from: mask) {
            return "\(ip)/\(cidr)"
        }
        return ip
    }

    var formattedTunnelPeer: String? {
        guard let ip = tunnelPeerIp, !ip.isEmpty else { return nil }
        if let mask = tunnelPeerSubnetMask, let cidr = Self.cidrPrefix(from: mask) {
            return "\(ip)/\(cidr)"
        }
        return ip
    }

    // [self-direct] minimuxer 建连时读取的有效 endpoint：Self 模式返回探活后的值，否则用存储值。
    var effectiveRemoteServerIp: String {
        if useSelfDirect && !useLocalVPN, let detected = Self.selfLockdownEndpoint() {
            return detected
        }
        return remoteServerIp
    }

    // [self-direct] 无后台轮询：需要时（拨开关 / 回前台）主动触发一次重扫，
    // 让 minimuxer refreshEndpoint 按"探活回退"重选接口、刷新 Reachable。省电、够用。
    func restartSelfDirectWatcher() {
        guard useSelfDirect, !useLocalVPN else { return }
        Task { await bindConnectionConfig() }
    }

    // [self-direct] 候选本机 IPv4（en0 → bridge* → 其它；UP|RUNNING、非 loopback/p2p、排除 pdp/utun/ipsec）。
    static func lockdownCandidateIPs() -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(first) }
        var wifi: [String] = []
        var hotspot: [String] = []
        var other: [String] = []
        for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let flags = Int32(ptr.pointee.ifa_flags)
            guard let addrPtr = ptr.pointee.ifa_addr else { continue }
            let addr = addrPtr.pointee
            guard addr.sa_family == UInt8(AF_INET) else { continue }
            guard (flags & IFF_UP) != 0, (flags & IFF_RUNNING) != 0,
                  (flags & IFF_LOOPBACK) == 0, (flags & IFF_POINTOPOINT) == 0 else { continue }
            let name = String(cString: ptr.pointee.ifa_name)
            if name.hasPrefix("pdp") || name.hasPrefix("utun") || name.hasPrefix("ipsec") { continue }
            var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(addrPtr, socklen_t(addr.sa_len), &hostname, socklen_t(hostname.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let ip = String(cString: hostname)
            guard !ip.isEmpty, !ip.hasPrefix("127."), ip != "0.0.0.0" else { continue }
            if name == "en0" { wifi.append(ip) }
            else if name.hasPrefix("bridge") { hotspot.append(ip) }
            else { other.append(ip) }
        }
        return wifi + hotspot + other
    }

    // [self-direct] 本机 lockdown endpoint：按优先级逐个探活(::ffff:<ip>:62078, lo0-bind TCP)，
    // 返回第一个真能连上的（坏接口自动跳过、回退到热点等）；都不通则退回首选候选（不比旧行为差）。
    // 省电：接口集合没变且 10s 内探过 → 直接用缓存，不做 socket 探活；只有接口变化/缓存过期才重探。
    private static var cachedEndpoint: String?
    private static var cachedCandidateSet: [String] = []
    private static var lastProbeTime: Date = .distantPast
    static func selfLockdownEndpoint() -> String? {
        let candidates = lockdownCandidateIPs()
        guard !candidates.isEmpty else { cachedEndpoint = nil; cachedCandidateSet = []; return nil }
        let now = Date()
        if candidates == cachedCandidateSet, let c = cachedEndpoint, now.timeIntervalSince(lastProbeTime) < 10 {
            return c
        }
        var result: String? = "::ffff:\(candidates[0])"
        for ip in candidates where probeLockdownPort(ip: ip, port: 62078, timeout: 1.2) {
            result = "::ffff:\(ip)"
            break
        }
        cachedEndpoint = result
        cachedCandidateSet = candidates
        lastProbeTime = now
        return result
    }

    // [self-direct] 照 ldprobe/PPSign：AF_INET6 双栈 + IPV6_BOUND_IF=lo0 + 源绑 ::ffff:<ip>:0，
    // 非阻塞 connect + select 超时 + SO_ERROR，判断 lockdown 端口是否可直连。
    static func probeLockdownPort(ip: String, port: UInt16, timeout: TimeInterval) -> Bool {
        let IPV6_BOUND_IF: Int32 = 125  // Darwin netinet6/in6.h
        var dest = sockaddr_in6()
        dest.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        dest.sin6_family = sa_family_t(AF_INET6)
        dest.sin6_port = port.bigEndian
        guard inet_pton(AF_INET6, "::ffff:\(ip)", &dest.sin6_addr) == 1 else { return false }
        var src = dest
        src.sin6_port = 0

        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var v6only: Int32 = 0
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, socklen_t(MemoryLayout<Int32>.size))
        var nosigpipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, socklen_t(MemoryLayout<Int32>.size))
        let lo0 = if_nametoindex("lo0")
        guard lo0 != 0 else { return false }
        var bound = lo0
        setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &bound, socklen_t(MemoryLayout<u_int>.size))

        let bindOK = withUnsafePointer(to: &src) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bindOK == 0 else { return false }

        let origFlags = fcntl(fd, F_GETFL, 0)
        guard origFlags != -1 else { return false }
        _ = fcntl(fd, F_SETFL, origFlags | O_NONBLOCK)

        let connectResult = withUnsafePointer(to: &dest) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if connectResult != 0 {
            guard errno == EINPROGRESS else { return false }
            var writeSet = fd_set()
            __darwin_fd_set(fd, &writeSet)
            var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - floor(timeout)) * 1_000_000))
            let sel = select(fd + 1, nil, &writeSet, nil, &tv)
            guard sel > 0 else { return false }
            var sockErr: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockErr, &len) == 0 else { return false }
            return sockErr == 0
        }
        return true
    }

    static func cidrPrefix(from subnetMask: String) -> Int? {
        let octets = subnetMask.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4 else { return nil }
        return octets.reduce(0) { $0 + $1.nonzeroBitCount }
    }
}

extension UserDefaults {
    @objc var tunnelOverridePeerIp: String? {
        get { self.string(forKey: "TunnelOverridePeerIp") }
        set { self.set(newValue, forKey: "TunnelOverridePeerIp") }
    }

    @objc var remoteServerIp: String? {
        get { self.string(forKey: "RemoteServerIp") }
        set { self.set(newValue, forKey: "RemoteServerIp") }
    }

    // [self-direct]
    @objc var useSelfDirect: Bool {
        get { self.bool(forKey: "UseSelfDirect") }
        set { self.set(newValue, forKey: "UseSelfDirect") }
    }

    @objc var wireGuardServerHost: String? {
        get { self.string(forKey: "WireGuardServerHost") }
        set { self.set(newValue, forKey: "WireGuardServerHost") }
    }

    var wireGuardServerPort: UInt16? {
        get {
            guard self.object(forKey: "WireGuardServerPort") != nil else { return nil }
            let val = self._wireGuardServerPort
            return (val > 0 && val <= 65535) ? UInt16(val) : nil
        }
        set {
            if let newValue {
                self._wireGuardServerPort = Int(newValue)
            } else {
                self.removeObject(forKey: "WireGuardServerPort")
            }
        }
    }

    @objc(wireGuardServerPort) private var _wireGuardServerPort: Int {
        get { self.integer(forKey: "WireGuardServerPort") }
        set { self.set(newValue, forKey: "WireGuardServerPort") }
    }
}
