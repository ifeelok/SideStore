//
//  Bundle+AltStore.swift
//  AltStore
//
//  Created by Riley Testut on 5/30/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import Foundation
import CodeSignKit

private let appGroupsLock = NSLock()
private nonisolated(unsafe) var appGroupsCache: [URL: (modDate: Date?, groups: [String])] = [:]

// @livecontainer
private extension Bundle {
    @objc dynamic static let activeBundle: Bundle = Bundle.main
    @objc dynamic static let storeAppBundleIdentifier = "com.SideStore.SideStore"
    @objc dynamic static let appbundleIdentifier = "com.SideStore.SideStore"
}

// fork: 只用来定位"这段代码所在的二进制"的 bundle —— 在二合一里就是
//       Payload/LiveContainer.app/Frameworks/SideStoreApp.framework，
//       它的 Info.plist 保留了 SideStore 自己的 CFBundleShortVersionString / CFBundleVersion。
private final class SideStoreBundleToken {}

public extension Bundle
{
    struct Info
    {
        public static let activeBundle: Bundle = Bundle.activeBundle
        public static let activeBundleURL: URL = activeBundle.bundleURL
        public static let activeBundleVersion: String = {
            let info = activeBundle.infoDictionary
            let version = (info?["CFBundleShortVersionString"] as? String) ?? "?.?.?"
            let build = (info?["CFBundleVersion"] as? String).map { " (\($0))" } ?? "(????)"
            return NSLocalizedString(String(format: "Version %@%@", version, build), comment: "SideStore Version")
        }()

        // fork: 二合一里 `Bundle.activeBundle` 被 LiveContainer 的 SideStoreHooks 换成宿主 bundle
        //       （swizzleClassMethod(NSBundle.activeBundle)），所以设置页只显示 LC 的
        //       "Version 3.8.19 (3.8.19-hb+self)"，看不到 SideStore 自己的构建号；而底部那行
        //       同时带 LC + SS 版本的水印也已经默认关闭（LC dd3ddc4）。
        //       这里用"本二进制所在 bundle"取 SideStore 的版本，形如 0.7.0-20270102.1+456a44c。
        //       取不到时返回 nil，由调用方决定不显示这一行。
        public static let sideStoreBundleVersion: String? = {
            let info = Bundle(for: SideStoreBundleToken.self).infoDictionary
            guard let version = info?["CFBundleShortVersionString"] as? String, !version.isEmpty else { return nil }
            let build = info?["CFBundleVersion"] as? String
            let buildSuffix = (build != nil && build != version) ? " (\(build!))" : ""
            return "SideStore \(version)\(buildSuffix)"
        }()
        public static let activeBundleIdentifier: String = activeBundle.bundleIdentifier!
        public static let storeAppBundleIdentifier = Bundle.storeAppBundleIdentifier
        public static let appbundleIdentifier = Bundle.appbundleIdentifier
 
        public static let certificateID = "ALTCertificateID"
     
        public static let urlTypes = "CFBundleURLTypes"
        public static let exportedUTIs = "UTExportedTypeDeclarations"
        public static let backgroundModes = "UIBackgroundModes"
    }
}

public extension Bundle
{
    var infoPlistURL: URL {
        let infoPlistURL = self.bundleURL.appendingPathComponent("Info.plist")
        return infoPlistURL
    }
    
    var provisioningProfileURL: URL {
        let provisioningProfileURL = self.bundleURL.appendingPathComponent("embedded.mobileprovision")
        return provisioningProfileURL
    }
    
    var certificateURL: URL {
        let certificateURL = self.bundleURL.appendingPathComponent("ALTCertificate.p12")
        return certificateURL
    }
    
    var altstorePlistURL: URL {
        let altstorePlistURL = self.bundleURL.appendingPathComponent("AltStore.plist")
        return altstorePlistURL
    }
}

public extension Bundle
{
    // @livecontainer
    @objc dynamic static let baseAltStoreAppGroupID = "group." + Bundle.Info.appbundleIdentifier

    var appGroups: [String] {
        guard let execURL = self.executableURL else { return [] }

        let modDate = (try? execURL.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate

        return appGroupsLock.withLock {
            if let entry = appGroupsCache[execURL], entry.modDate == modDate {
                return entry.groups
            }

            let groups: [String] = {
                guard let rawEntitlements = try? MachOParser.entitlements(at: execURL),
                      let data = rawEntitlements.data(using: .utf8),
                      let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
                      let appGroups = plist["com.apple.security.application-groups"] as? [String] else {
                    return []
                }
                return appGroups
            }()

            appGroupsCache[execURL] = (modDate: modDate, groups: groups)
            return groups
        }
    }
    
    // @livecontainer
    @objc dynamic var altstoreAppGroup: String? {
        let appGroup = self.appGroups.first { $0.contains(Bundle.baseAltStoreAppGroupID) }
        return appGroup
    }
    
}

public extension String {
    var isAltStoreAppID: Bool {
        let activeID   = Bundle.Info.activeBundleIdentifier
        let altstoreID = Bundle.Info.appbundleIdentifier
        
        let matchesActiveBundle   = !activeID.isEmpty && self.contains(activeID)
        let matchesAltStoreBundle = !altstoreID.isEmpty && self.contains(altstoreID)
        
        return matchesActiveBundle || matchesAltStoreBundle
    }
}
