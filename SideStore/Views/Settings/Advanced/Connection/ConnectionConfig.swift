//
//  ConnectionConfig.swift
//  SideStore
//
//  Created by Magesh K on 02/03/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import SwiftUI
import Combine

final class ConnectionConfig: ObservableObject {
    static let shared = ConnectionConfig()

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
        didSet { Self.useLocalVPNStorage = useLocalVPN }
    }

    // [self-direct] 本机直连：Remote Server 模式下自动用 ::ffff:<本机 en0/热点 IPv4> 作为 lockdown endpoint，
    // 免去手填、换网自动跟随。仅在 !useLocalVPN 时生效。
    @Published var useSelfDirect: Bool = useSelfDirectStorage {
        didSet { Self.useSelfDirectStorage = useSelfDirect }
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

    // [self-direct] minimuxer 建连时读取的有效 endpoint：Self 模式返回实时探测值，否则用存储值。
    var effectiveRemoteServerIp: String {
        if useSelfDirect && !useLocalVPN, let detected = Self.selfLockdownEndpoint() {
            return detected
        }
        return remoteServerIp
    }

    // [self-direct] 探测本机 Wi-Fi(en0/bridge100) IPv4，拼成 IPv4-mapped IPv6（::ffff:x.x.x.x）。
    // 裸 IPv4 自连本机 lockdown 会被拒/绕 AP，必须用 ::ffff: 形式命中本机回环上的监听。
    static func selfLockdownEndpoint() -> String? {
        guard let first = ifaddrs_head() else { return nil }
        defer { freeifaddrs(first) }
        var wifi: String? = nil
        var hotspot: String? = nil
        var other: String? = nil
        for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let flags = Int32(ptr.pointee.ifa_flags)
            guard let addrPtr = ptr.pointee.ifa_addr else { continue }
            let addr = addrPtr.pointee
            guard addr.sa_family == UInt8(AF_INET) else { continue }
            // 必须 UP|RUNNING，且非 loopback、非 point-to-point（蜂窝 pdp 是 p2p，不回环）
            guard (flags & IFF_UP) != 0, (flags & IFF_RUNNING) != 0,
                  (flags & IFF_LOOPBACK) == 0, (flags & IFF_POINTOPOINT) == 0 else { continue }
            let name = String(cString: ptr.pointee.ifa_name)
            // 排除蜂窝与隧道接口（ldprobe 同款过滤）
            if name.hasPrefix("pdp") { continue }
            if name.hasPrefix("utun") || name.hasPrefix("ipsec") { continue }
            var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(addrPtr, socklen_t(addr.sa_len), &hostname, socklen_t(hostname.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let ip = String(cString: hostname)
            guard !ip.isEmpty, !ip.hasPrefix("127.") else { continue }
            if name == "en0" {
                if wifi == nil { wifi = ip }
            } else if name.hasPrefix("bridge") {
                if hotspot == nil { hotspot = ip }
            } else if other == nil {
                other = ip
            }
        }
        guard let ip = wifi ?? hotspot ?? other else { return nil }
        return "::ffff:\(ip)"
    }

    private static func ifaddrs_head() -> UnsafeMutablePointer<ifaddrs>? {
        var ptr: UnsafeMutablePointer<ifaddrs>? = nil
        return getifaddrs(&ptr) == 0 ? ptr : nil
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
