import AudioToolbox
import AVFoundation
import Cocoa
import CoreMedia
import CryptoKit
import Foundation
import Security
import UserNotifications
import VideoToolbox

// MARK: - Samport Auth v2 Cryptography (HMAC-SHA256 + AES-256-GCM + Replay Protection)

final class SamportCrypto {
    static let shared = SamportCrypto()
    static let tcpDomain = "SAMPORT-TCP-V2"
    static let udpAuthDomain = "SAMPORT-UDP-V2"
    static let udpEncAAD = "SAMPORT-UDP-ENC-V2"
    static let maxClockSkewSec: Int64 = 120

    private let lock = NSLock()
    private var cachedKey: Data?
    private var seenNonces = [String: TimeInterval]()

    var keyFileURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport.appendingPathComponent("Samport", isDirectory: true).appendingPathComponent("pair_key")
    }

    static func parseHexKey(_ hex: String) -> Data? {
        let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard clean.count == 64 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(32)
        var idx = clean.startIndex
        for _ in 0..<32 {
            let next = clean.index(idx, offsetBy: 2)
            guard let b = UInt8(clean[idx..<next], radix: 16) else { return nil }
            bytes.append(b)
            idx = next
        }
        return Data(bytes)
    }

    static func toHex(_ data: Data) -> String {
        return data.map { String(format: "%02x", $0) }.joined()
    }

    static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        if status != errSecSuccess {
            for i in 0..<count { bytes[i] = UInt8.random(in: 0...255) }
        }
        return Data(bytes)
    }

    func loadOrCreateKey() -> Data {
        lock.lock()
        defer { lock.unlock() }
        if let k = cachedKey, k.count == 32 { return k }
        let url = keyFileURL
        if let text = try? String(contentsOf: url, encoding: .utf8),
           let parsed = SamportCrypto.parseHexKey(text) {
            cachedKey = parsed
            return parsed
        }
        let fresh = SamportCrypto.randomBytes(32)
        saveKeyLocked(fresh)
        return fresh
    }

    func setAndSaveKey(_ key: Data) {
        guard key.count == 32 else { return }
        lock.lock()
        defer { lock.unlock() }
        saveKeyLocked(key)
    }

    private func saveKeyLocked(_ key: Data) {
        cachedKey = key
        let url = keyFileURL
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let hex = SamportCrypto.toHex(key) + "\n"
        try? hex.write(to: url, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    func keyHex() -> String {
        return SamportCrypto.toHex(loadOrCreateKey())
    }

    private func checkTimestampAndRecordNonce(scope: String, tsSec: Int64, nonceId: String) -> Bool {
        guard nonceId.count >= 8 else { return false }
        let nowSec = Int64(Date().timeIntervalSince1970)
        guard abs(nowSec - tsSec) <= SamportCrypto.maxClockSkewSec else { return false }
        let nowUptime = ProcessInfo.processInfo.systemUptime
        let cacheKey = "\(scope):\(nonceId)"
        lock.lock()
        defer { lock.unlock() }
        if seenNonces.count > 1024 {
            seenNonces = seenNonces.filter { (nowUptime - $0.value) <= 180.0 }
        }
        if seenNonces[cacheKey] != nil {
            return false
        }
        seenNonces[cacheKey] = nowUptime
        return true
    }

    private func hmacSha256(key: Data, data: Data) -> Data {
        let symKey = SymmetricKey(data: key)
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: symKey)
        return Data(mac)
    }

    private func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= (a[i] ^ b[i])
        }
        return diff == 0
    }

    /// Builds binary TCP :7240 "AUT2" preamble matching Fold8DeXDaemon.java.
    func buildTcpAuthPreamble(innerMagic: String, cmdBytes: [UInt8]? = nil) -> [UInt8]? {
        let magicBytes = Array(innerMagic.utf8)
        guard magicBytes.count == 4 else { return nil }
        let key = loadOrCreateKey()
        let tsSec = Int64(Date().timeIntervalSince1970)
        let nonce = SamportCrypto.randomBytes(16)

        var tsBE = tsSec.bigEndian
        let tsData = withUnsafeBytes(of: &tsBE) { Data($0) }

        var macInput = Data(SamportCrypto.tcpDomain.utf8)
        macInput.append(tsData)
        macInput.append(nonce)
        macInput.append(contentsOf: magicBytes)
        var cmdLenData = Data()
        if let cmd = cmdBytes {
            var lenBE = UInt32(cmd.count).bigEndian
            cmdLenData = withUnsafeBytes(of: &lenBE) { Data($0) }
            macInput.append(cmdLenData)
            macInput.append(contentsOf: cmd)
        }
        let mac = hmacSha256(key: key, data: macInput)

        var out = [UInt8]()
        out.reserveCapacity(64 + (cmdBytes?.count ?? 0) + 4)
        out.append(contentsOf: Array("AUT2".utf8))
        out.append(contentsOf: tsData)
        out.append(contentsOf: nonce)
        out.append(contentsOf: magicBytes)
        if let cmd = cmdBytes {
            out.append(contentsOf: cmdLenData)
            out.append(contentsOf: cmd)
        }
        out.append(contentsOf: mac)
        return out
    }

    func signUdpText(_ payload: String) -> String {
        let key = loadOrCreateKey()
        let tsSec = Int64(Date().timeIntervalSince1970)
        let nonceHex = SamportCrypto.toHex(SamportCrypto.randomBytes(8))
        let canonical = "\(SamportCrypto.udpAuthDomain):\(tsSec):\(nonceHex):\(payload)"
        let mac = hmacSha256(key: key, data: Data(canonical.utf8))
        return "SAUTH:\(tsSec):\(nonceHex):\(SamportCrypto.toHex(mac)):\(payload)"
    }

    func verifyUdpText(_ raw: String, scope: String) -> String? {
        guard raw.hasPrefix("SAUTH:") else { return nil }
        let after = raw.dropFirst(6)
        guard let i1 = after.firstIndex(of: ":") else { return nil }
        let rest1 = after[after.index(after: i1)...]
        guard let i2 = rest1.firstIndex(of: ":") else { return nil }
        let rest2 = rest1[rest1.index(after: i2)...]
        guard let i3 = rest2.firstIndex(of: ":") else { return nil }

        guard let tsSec = Int64(after[..<i1]) else { return nil }
        let nonceHex = String(rest1[..<i2])
        let macHex = String(rest2[..<i3])
        let payload = String(rest2[rest2.index(after: i3)...])

        guard let providedMac = SamportCrypto.parseHexKey(macHex) else { return nil }
        let key = loadOrCreateKey()
        let canonical = "\(SamportCrypto.udpAuthDomain):\(tsSec):\(nonceHex):\(payload)"
        let expectedMac = hmacSha256(key: key, data: Data(canonical.utf8))
        guard constantTimeEquals(expectedMac, providedMac) else { return nil }
        guard checkTimestampAndRecordNonce(scope: scope, tsSec: tsSec, nonceId: nonceHex) else { return nil }
        return payload
    }

    func decryptUdpMessage(_ raw: String, scope: String) -> String? {
        guard raw.hasPrefix("SENC:") else { return nil }
        let b64 = String(raw.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let blob = Data(base64Encoded: b64), blob.count >= 12 + 16 + 1 else { return nil }
        let ivData = blob.subdata(in: 0..<12)
        let ctData = blob.subdata(in: 12..<(blob.count - 16))
        let tagData = blob.subdata(in: (blob.count - 16)..<blob.count)
        do {
            let key = SymmetricKey(data: loadOrCreateKey())
            let nonce = try AES.GCM.Nonce(data: ivData)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ctData, tag: tagData)
            let plainData = try AES.GCM.open(box, using: key, authenticating: Data(SamportCrypto.udpEncAAD.utf8))
            guard let plain = String(data: plainData, encoding: .utf8) else { return nil }
            guard let c1 = plain.firstIndex(of: ":") else { return nil }
            let after1 = plain[plain.index(after: c1)...]
            guard let c2 = after1.firstIndex(of: ":") else { return nil }
            guard let tsSec = Int64(plain[..<c1]) else { return nil }
            let innerNonce = String(after1[..<c2])
            let ivHex = SamportCrypto.toHex(ivData)
            guard checkTimestampAndRecordNonce(scope: scope, tsSec: tsSec, nonceId: "\(ivHex)_\(innerNonce)") else { return nil }
            return String(after1[after1.index(after: c2)...])
        } catch {
            return nil
        }
    }

    static func isValidIPv4(_ ip: String) -> Bool {
        var addr = in_addr()
        return inet_pton(AF_INET, ip.trimmingCharacters(in: .whitespacesAndNewlines), &addr) == 1
    }

    static func isValidHttpUrl(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count >= 10 && s.count <= 4096 else { return false }
        for scalar in s.unicodeScalars {
            if scalar.value <= 0x1F || scalar.value == 0x7F || CharacterSet.whitespacesAndNewlines.contains(scalar) {
                return false
            }
        }
        guard let url = URL(string: s),
              let scheme = url.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"),
              let host = url.host, !host.isEmpty else {
            return false
        }
        return true
    }
}

// MARK: - Persistent Rotating Action & Session Logger (~/Library/Logs/Samport/samport.log)

final class SamportLogger {
    static let shared = SamportLogger()
    private let queue = DispatchQueue(label: "com.samport.logger", qos: .utility)
    private let maxFileSize: UInt64 = 5 * 1024 * 1024
    private let formatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return df
    }()

    var logDirectoryURL: URL {
        let home = FileManager.default.homeDirectoryForCurrentUser
        return home.appendingPathComponent("Library/Logs/Samport", isDirectory: true)
    }

    var logFileURL: URL {
        return logDirectoryURL.appendingPathComponent("samport.log")
    }

    var phoneLogFileURL: URL {
        return logDirectoryURL.appendingPathComponent("samport_phone.log")
    }

    func log(_ category: String, _ message: String) {
        let ts = formatter.string(from: Date())
        let cleanMsg = message.replacingOccurrences(of: "\n", with: " ").replacingOccurrences(of: "\r", with: " ")
        let line = "\(ts) [\(category.uppercased())] \(cleanMsg)\n"
        queue.async { [weak self] in
            guard let self = self else { return }
            let fm = FileManager.default
            let dir = self.logDirectoryURL
            let file = self.logFileURL
            do {
                if !fm.fileExists(atPath: dir.path) {
                    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                }
                if fm.fileExists(atPath: file.path),
                   let attrs = try? fm.attributesOfItem(atPath: file.path),
                   let size = attrs[.size] as? UInt64,
                   size > self.maxFileSize {
                    let rotated = dir.appendingPathComponent("samport.log.1")
                    try? fm.removeItem(at: rotated)
                    try? fm.moveItem(at: file, to: rotated)
                }
                if let data = line.data(using: .utf8) {
                    if fm.fileExists(atPath: file.path),
                       let handle = try? FileHandle(forWritingTo: file) {
                        defer { try? handle.close() }
                        _ = try? handle.seekToEnd()
                        try? handle.write(contentsOf: data)
                    } else {
                        try data.write(to: file, options: .atomic)
                    }
                }
            } catch {}
        }
    }
}

// MARK: - POSIX Socket Helpers

private func createTCPListener(port: UInt16, acceptTimeoutSec: Int = 12) -> Int32 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }
    var yes: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
    if acceptTimeoutSec > 0 {
        var tv = timeval(tv_sec: acceptTimeoutSec, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr.s_addr = INADDR_ANY.bigEndian
    let bindRes = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    if bindRes < 0 || listen(fd, 4) < 0 {
        close(fd)
        return -1
    }
    return fd
}

private func connectTCPSocket(host: String, port: UInt16, timeoutSec: Int = 8) -> Int32 {
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else { return -1 }

    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }
    var tv = timeval(tv_sec: timeoutSec, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    // On macOS XNU/Darwin, TCP_CONNECTIONTIMEOUT (0x106) bounds connect() SYN retries (SO_SNDTIMEO does NOT).
    var connTimeout = Int32(max(1, timeoutSec))
    setsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &connTimeout, socklen_t(MemoryLayout<Int32>.size))
    var yes: Int32 = 1
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))

    let res = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    if res < 0 {
        close(fd)
        return -1
    }
    return fd
}

private func sendAll(fd: Int32, bytes: [UInt8]) -> Bool {
    guard fd >= 0, !bytes.isEmpty else { return false }
    var sent = 0
    return bytes.withUnsafeBytes { rawBuf in
        guard let base = rawBuf.baseAddress else { return false }
        while sent < bytes.count {
            let n = send(fd, base.advanced(by: sent), bytes.count - sent, 0)
            if n < 0 {
                let err = errno
                if err == EINTR { continue }
                return false
            }
            if n == 0 { return false }
            sent += n
        }
        return true
    }
}

/// Reads exactly `count` bytes from `fd`.
/// Set `retryOnTimeout: true` ONLY for long-lived RTP streaming sockets where static screens may pause >2s;
/// short request/response sockets MUST pass `retryOnTimeout: false` so SO_RCVTIMEO aborts cleanly.
private func recvExact(fd: Int32, count: Int, retryOnTimeout: Bool = false, isRunning: () -> Bool) -> [UInt8]? {
    var buf = [UInt8](repeating: 0, count: count)
    var got = 0
    while got < count {
        if !isRunning() { return nil }
        let n = buf.withUnsafeMutableBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress else { return -1 }
            return recv(fd, base.advanced(by: got), count - got, 0)
        }
        if n > 0 {
            got += n
        } else if n == 0 {
            return nil
        } else {
            let err = errno
            if err == EINTR { continue }
            if retryOnTimeout && (err == EAGAIN || err == EWOULDBLOCK) { continue }
            return nil
        }
    }
    return buf
}

// MARK: - Low-Latency CoreAudio LPCM 48kHz 16-bit Big-Endian Stereo Player (PID 0x1100)

final class LPCMAudioPlayer {
    private var audioQueue: AudioQueueRef?
    private let lock = NSLock()
    private let lifecycleLock = NSLock()
    private var isDisposed = false
    private var freeBuffers = [AudioQueueBufferRef]()
    private var inFlightBuffers: Int = 0
    private var isStarted = false
    private let bufferCount = 48
    private let bufferByteSize: UInt32 = 4096
    var isMuted: Bool = false

    init() {
        setupQueue()
    }

    deinit {
        stop()
    }

    private func setupQueue() {
        var fmt = AudioStreamBasicDescription(
            mSampleRate: 48000.0,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsBigEndian | kLinearPCMFormatFlagIsPacked,
            mBytesPerPacket: 4,
            mFramesPerPacket: 1,
            mBytesPerFrame: 4,
            mChannelsPerFrame: 2,
            mBitsPerChannel: 16,
            mReserved: 0
        )

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        var q: AudioQueueRef?
        let status = AudioQueueNewOutput(
            &fmt,
            { userData, queue, buffer in
                guard let userData = userData else { return }
                let player = Unmanaged<LPCMAudioPlayer>.fromOpaque(userData).takeUnretainedValue()
                player.recycleBuffer(buffer)
            },
            selfPtr,
            nil,
            nil,
            0,
            &q
        )
        guard status == noErr, let validQueue = q else { return }
        AudioQueueSetParameter(validQueue, kAudioQueueParam_Volume, 1.0)

        lock.lock()
        self.audioQueue = validQueue
        for _ in 0..<bufferCount {
            var buf: AudioQueueBufferRef?
            if AudioQueueAllocateBuffer(validQueue, bufferByteSize, &buf) == noErr, let b = buf {
                freeBuffers.append(b)
            }
        }
        lock.unlock()
    }

    private func recycleBuffer(_ buffer: AudioQueueBufferRef) {
        lock.lock()
        defer { lock.unlock() }
        guard !isDisposed else { return }
        if inFlightBuffers > 0 {
            inFlightBuffers -= 1
        }
        if inFlightBuffers == 0 {
            isStarted = false
        }
        if freeBuffers.count < bufferCount {
            freeBuffers.append(buffer)
        }
    }

    func enqueueLPCM(_ pcmBytes: [UInt8]) {
        guard !isMuted, pcmBytes.count >= 4 else { return }
        // Serialize against stop() so AudioQueueDispose can never free buffers while memcpy/enqueue runs
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }

        lock.lock()
        guard !isDisposed, let q = audioQueue else {
            lock.unlock()
            return
        }
        lock.unlock()

        var offset = 0
        let end = (pcmBytes.count / 4) * 4

        while offset < end {
            let chunkLen = min(Int(bufferByteSize), end - offset)
            lock.lock()
            let bufOpt = (!isDisposed && !freeBuffers.isEmpty) ? freeBuffers.removeFirst() : nil
            lock.unlock()

            guard let buf = bufOpt else {
                break
            }

            pcmBytes.withUnsafeBytes { raw in
                if let src = raw.baseAddress {
                    memcpy(buf.pointee.mAudioData, src.advanced(by: offset), chunkLen)
                }
            }
            buf.pointee.mAudioDataByteSize = UInt32(chunkLen)
            let err = AudioQueueEnqueueBuffer(q, buf, 0, nil)
            if err != noErr {
                lock.lock()
                if !isDisposed && freeBuffers.count < bufferCount {
                    freeBuffers.append(buf)
                }
                lock.unlock()
                break
            }

            var shouldStart = false
            lock.lock()
            if !isDisposed {
                inFlightBuffers += 1
                if !isStarted && inFlightBuffers >= 2 {
                    isStarted = true
                    shouldStart = true
                }
            }
            lock.unlock()

            if shouldStart {
                AudioQueueStart(q, nil)
            }
            offset += chunkLen
        }
    }

    func stop() {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        lock.lock()
        guard !isDisposed, let q = audioQueue else {
            isDisposed = true
            lock.unlock()
            return
        }
        isDisposed = true
        audioQueue = nil
        isStarted = false
        inFlightBuffers = 0
        freeBuffers.removeAll()
        lock.unlock()
        AudioQueueStop(q, true)
        AudioQueueDispose(q, true)
    }
}

// MARK: - WFD UIBC Client (Touch / Mouse / Scroll / Keyboard)

final class UIBCClient {
    private let stateLock = NSLock()
    private var fd: Int32 = -1
    private var lastHost: String = ""
    private var lastPort: UInt16 = 0
    private var lastReconnectAttempt: TimeInterval = 0
    private var isClosed = true
    private let queue = DispatchQueue(label: "com.fold8.dex.uibc", qos: .userInteractive)
    private let moveLock = NSLock()
    private var pendingMove: (pointerId: UInt8, x: Int, y: Int)?
    private var moveDrainScheduled = false
    private var _streamWidth: Int = 1920
    private var _streamHeight: Int = 1080

    var streamWidth: Int {
        get { stateLock.lock(); defer { stateLock.unlock() }; return _streamWidth }
        set { stateLock.lock(); _streamWidth = newValue; stateLock.unlock() }
    }
    var streamHeight: Int {
        get { stateLock.lock(); defer { stateLock.unlock() }; return _streamHeight }
        set { stateLock.lock(); _streamHeight = newValue; stateLock.unlock() }
    }

    func connect(host: String, port: UInt16) -> Bool {
        closeSocket()
        stateLock.lock()
        self.lastHost = host
        self.lastPort = port
        self.isClosed = false
        stateLock.unlock()
        for attempt in 0..<3 {
            let sock = connectTCPSocket(host: host, port: port, timeoutSec: 3)
            if sock >= 0 {
                var svcType: Int32 = Int32(NET_SERVICE_TYPE_VO)
                setsockopt(sock, SOL_SOCKET, SO_NET_SERVICE_TYPE, &svcType, socklen_t(MemoryLayout<Int32>.size))
                var tos: Int32 = 0xB8 // DSCP EF (Wi-Fi WMM AC_VO highest interactive priority)
                setsockopt(sock, IPPROTO_IP, IP_TOS, &tos, socklen_t(MemoryLayout<Int32>.size))
                stateLock.lock()
                if self.isClosed {
                    stateLock.unlock()
                    close(sock)
                    return false
                }
                let prev = self.fd
                self.fd = sock
                stateLock.unlock()
                if prev >= 0 { close(prev) }
                sendHIDKeyboardInit()
                return true
            }
            if attempt < 2 { Thread.sleep(forTimeInterval: 0.2) }
        }
        SamportLogger.shared.log("UIBC", "Failed connecting to UIBC \(host):\(port) after 3 attempts")
        return false
    }

    private func sendPacketOrReconnect(_ pkt: [UInt8], label: String) {
        stateLock.lock()
        var currentFD = self.fd
        let closed = self.isClosed
        let host = self.lastHost
        let port = self.lastPort
        let now = ProcessInfo.processInfo.systemUptime
        let shouldReconnect = (currentFD < 0 && !closed && !host.isEmpty && port > 0 && (now - lastReconnectAttempt) >= 1.0)
        if shouldReconnect { lastReconnectAttempt = now }
        stateLock.unlock()

        if shouldReconnect {
            let sock = connectTCPSocket(host: host, port: port, timeoutSec: 1)
            if sock >= 0 {
                var svcType: Int32 = Int32(NET_SERVICE_TYPE_VO)
                setsockopt(sock, SOL_SOCKET, SO_NET_SERVICE_TYPE, &svcType, socklen_t(MemoryLayout<Int32>.size))
                var tos: Int32 = 0xB8
                setsockopt(sock, IPPROTO_IP, IP_TOS, &tos, socklen_t(MemoryLayout<Int32>.size))
                stateLock.lock()
                if self.isClosed {
                    stateLock.unlock()
                    close(sock)
                    return
                }
                let prev = self.fd
                self.fd = sock
                currentFD = sock
                stateLock.unlock()
                if prev >= 0 { close(prev) }
                SamportLogger.shared.log("UIBC", "Reconnected UIBC socket to \(host):\(port)")
            }
        }
        guard currentFD >= 0 else { return }
        if !sendAll(fd: currentFD, bytes: pkt) {
            SamportLogger.shared.log("UIBC", "Send failed (\(label)) -> closing dead UIBC socket for reconnect")
            stateLock.lock()
            let toClose = (self.fd == currentFD) ? self.fd : -1
            if self.fd == currentFD { self.fd = -1 }
            stateLock.unlock()
            if toClose >= 0 { close(toClose) }
        }
    }

    func closeSocket() {
        moveLock.lock()
        pendingMove = nil
        moveDrainScheduled = false
        moveLock.unlock()
        stateLock.lock()
        isClosed = true
        let old = fd
        fd = -1
        stateLock.unlock()
        if old >= 0 {
            shutdown(old, SHUT_RDWR)
            close(old)
        }
    }

    func sendHIDKeyboardInit() {
        let pkt: [UInt8] = [
            0x00, 0x01, 0x00, 18,
            0x01, 0x00, 0x00, 0x00, 0x08,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00
        ]
        queue.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            self?.sendPacketOrReconnect(pkt, label: "HID_INIT")
        }
    }

    private func buildTouchPacket(action: UInt8, pointerId: UInt8, x: Int, y: Int) -> [UInt8] {
        let maxW = max(1, streamWidth - 1)
        let maxH = max(1, streamHeight - 1)
        let cx = UInt16(max(0, min(maxW, x)))
        let cy = UInt16(max(0, min(maxH, y)))
        return [
            0x00, 0x00, 0x00, 14,
            action, 0x00, 6,
            1, pointerId,
            UInt8((cx >> 8) & 0xFF), UInt8(cx & 0xFF),
            UInt8((cy >> 8) & 0xFF), UInt8(cy & 0xFF),
            0x00
        ]
    }

    /// True 2-pointer WFD UIBC Generic Touch packet (18 bytes: header 4B + IE 3B + numPtrs 1B + 2*5B).
    func sendMultiTouch(action: UInt8, p0: (Int, Int), p1: (Int, Int)) {
        if action != 2 {
            moveLock.lock()
            pendingMove = nil
            moveLock.unlock()
        }
        let maxW = max(1, streamWidth - 1)
        let maxH = max(1, streamHeight - 1)
        let x0 = UInt16(max(0, min(maxW, p0.0)))
        let y0 = UInt16(max(0, min(maxH, p0.1)))
        let x1 = UInt16(max(0, min(maxW, p1.0)))
        let y1 = UInt16(max(0, min(maxH, p1.1)))
        let pkt: [UInt8] = [
            0x00, 0x00, 0x00, 18,
            action, 0x00, 11,
            2,
            0, UInt8((x0 >> 8) & 0xFF), UInt8(x0 & 0xFF), UInt8((y0 >> 8) & 0xFF), UInt8(y0 & 0xFF),
            1, UInt8((x1 >> 8) & 0xFF), UInt8(x1 & 0xFF), UInt8((y1 >> 8) & 0xFF), UInt8(y1 & 0xFF)
        ]
        queue.async { [weak self] in
            self?.sendPacketOrReconnect(pkt, label: "MULTI_TOUCH_\(action)")
        }
    }

    func sendTouch(action: UInt8, pointerId: UInt8 = 0, x: Int, y: Int) {
        if action != 2 {
            // Cancel any pending stale move before DOWN or UP so clicks/releases are never out-of-order on Wi-Fi
            moveLock.lock()
            pendingMove = nil
            moveLock.unlock()
        }
        let pkt = buildTouchPacket(action: action, pointerId: pointerId, x: x, y: y)
        queue.async { [weak self] in
            self?.sendPacketOrReconnect(pkt, label: "TOUCH_\(action)")
        }
    }

    /// Latest-wins coalesced touch move for physical mouse dragging so Wi-Fi jitter never queues stale drag backlogs.
    func sendTouchMoveCoalesced(pointerId: UInt8 = 0, x: Int, y: Int) {
        moveLock.lock()
        pendingMove = (pointerId, x, y)
        let shouldSchedule = !moveDrainScheduled
        moveDrainScheduled = true
        moveLock.unlock()
        guard shouldSchedule else { return }
        queue.async { [weak self] in
            guard let self = self else { return }
            self.moveLock.lock()
            let item = self.pendingMove
            self.pendingMove = nil
            self.moveDrainScheduled = false
            self.moveLock.unlock()
            if let m = item {
                let pkt = self.buildTouchPacket(action: 2, pointerId: m.pointerId, x: m.x, y: m.y)
                self.sendPacketOrReconnect(pkt, label: "TOUCH_MOVE")
            }
        }
    }

    func sendKey(action: UInt8, key1: UInt16, key2: UInt16 = 0) {
        let pkt: [UInt8] = [
            0x00, 0x00, 0x00, 12,
            action, 0x00, 5,
            0x00,
            UInt8((key1 >> 8) & 0xFF), UInt8(key1 & 0xFF),
            UInt8((key2 >> 8) & 0xFF), UInt8(key2 & 0xFF)
        ]
        queue.async { [weak self] in
            self?.sendPacketOrReconnect(pkt, label: "KEY_\(action)")
        }
    }

    func sendScroll(vertical: Bool, direction: Int, amount: Int) {
        let ieId: UInt8 = vertical ? 6 : 7
        let mag = UInt16(max(1, min(0x1FFF, amount)))
        let dirBit = UInt16((direction & 1) << 13)
        let word = dirBit | mag
        let pkt: [UInt8] = [
            0x00, 0x00, 0x00, 10,
            ieId, 0x00, 2,
            UInt8((word >> 8) & 0xFF), UInt8(word & 0xFF),
            0x00
        ]
        queue.async { [weak self] in
            self?.sendPacketOrReconnect(pkt, label: "SCROLL")
        }
    }
}

// MARK: - Persistent Binary Mouse Hover & Wheel Scroll Stream (TCP :7240 "INPT")

final class DaemonInputClient {
    private var fd: Int32 = -1
    private var targetHost: String = ""
    private var targetPort: UInt16 = 7240
    private var lastReconnectAttempt: TimeInterval = 0
    private var isClosed = true
    private var isConnecting = false
    private let queue = DispatchQueue(label: "com.samport.daemoninput", qos: .userInteractive)
    private let reconnectQueue = DispatchQueue(label: "com.samport.daemoninput.reconnect", qos: .utility)
    private let stateLock = NSLock()
    private var pendingHover: (nx: Float, ny: Float)?
    private var hoverDrainScheduled = false
    private var pendingScroll: (nx: Float, ny: Float, h: Float, v: Float)?
    private var scrollDrainScheduled = false

    func connect(host: String, port: UInt16 = 7240) {
        queue.async { [weak self] in
            guard let self = self else { return }
            self.targetHost = host
            self.targetPort = port
            self.isClosed = false
            self.triggerAsyncReconnectIfNeeded()
        }
    }

    func closeSocket() {
        stateLock.lock()
        pendingHover = nil
        hoverDrainScheduled = false
        pendingScroll = nil
        scrollDrainScheduled = false
        stateLock.unlock()
        queue.async { [weak self] in
            guard let self = self else { return }
            self.isClosed = true
            if self.fd >= 0 {
                shutdown(self.fd, SHUT_RDWR)
                close(self.fd)
                self.fd = -1
            }
        }
    }

    private func triggerAsyncReconnectIfNeeded() {
        if fd >= 0 || isClosed || isConnecting || targetHost.isEmpty { return }
        let now = ProcessInfo.processInfo.systemUptime
        if now - lastReconnectAttempt < 1.5 { return }
        lastReconnectAttempt = now
        isConnecting = true
        let host = targetHost
        let port = targetPort
        reconnectQueue.async { [weak self] in
            let s = connectTCPSocket(host: host, port: port, timeoutSec: 2)
            var readySock: Int32 = -1
            if s >= 0 {
                var noDelay: Int32 = 1
                setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &noDelay, socklen_t(MemoryLayout<Int32>.size))
                var noSigPipe: Int32 = 1
                setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
                var svcType: Int32 = Int32(NET_SERVICE_TYPE_VO)
                setsockopt(s, SOL_SOCKET, SO_NET_SERVICE_TYPE, &svcType, socklen_t(MemoryLayout<Int32>.size))
                var tos: Int32 = 0xB8 // DSCP EF (Wi-Fi WMM AC_VO priority)
                setsockopt(s, IPPROTO_IP, IP_TOS, &tos, socklen_t(MemoryLayout<Int32>.size))
                if let authPreamble = SamportCrypto.shared.buildTcpAuthPreamble(innerMagic: "INPT"),
                   sendAll(fd: s, bytes: authPreamble) {
                    readySock = s
                } else {
                    close(s)
                }
            }
            guard let strongSelf = self else {
                if readySock >= 0 { close(readySock) }
                return
            }
            strongSelf.queue.async { [weak strongSelf] in
                guard let self = strongSelf else {
                    if readySock >= 0 { close(readySock) }
                    return
                }
                self.isConnecting = false
                if self.isClosed {
                    if readySock >= 0 { close(readySock) }
                    return
                }
                if readySock >= 0 {
                    if self.fd >= 0 { close(self.fd) }
                    self.fd = readySock
                }
            }
        }
    }

    private func buildPacket(type: UInt8, nx: Float, ny: Float, vx: Float, vy: Float) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 17)
        bytes[0] = type
        let vals: [UInt32] = [nx.bitPattern, ny.bitPattern, vx.bitPattern, vy.bitPattern]
        for (idx, bits) in vals.enumerated() {
            let base = 1 + idx * 4
            bytes[base]     = UInt8((bits >> 24) & 0xFF)
            bytes[base + 1] = UInt8((bits >> 16) & 0xFF)
            bytes[base + 2] = UInt8((bits >> 8) & 0xFF)
            bytes[base + 3] = UInt8(bits & 0xFF)
        }
        return bytes
    }

    private func sendPacketOnQueue(_ pkt: [UInt8]) {
        if fd < 0 {
            // Never block the input queue or buffer stale ticks while reconnecting over Wi-Fi
            triggerAsyncReconnectIfNeeded()
            return
        }
        if !sendAll(fd: fd, bytes: pkt) {
            close(fd)
            fd = -1
            triggerAsyncReconnectIfNeeded()
        }
    }

    func cancelPendingHover() {
        stateLock.lock()
        pendingHover = nil
        stateLock.unlock()
    }

    private var lastActivityPokeSent: TimeInterval = 0

    func sendUserActivityPokeThrottled() {
        let now = ProcessInfo.processInfo.systemUptime
        guard now - lastActivityPokeSent >= 8.0 else { return }
        lastActivityPokeSent = now
        queue.async { [weak self] in
            guard let self = self else { return }
            self.sendPacketOnQueue(self.buildPacket(type: 4, nx: 0, ny: 0, vx: 0, vy: 0))
        }
    }

    func sendHover(nx: Float, ny: Float) {
        stateLock.lock()
        pendingHover = (nx, ny)
        let shouldSchedule = !hoverDrainScheduled
        hoverDrainScheduled = true
        stateLock.unlock()
        guard shouldSchedule else { return }
        queue.async { [weak self] in
            guard let self = self else { return }
            self.stateLock.lock()
            let item = self.pendingHover
            self.pendingHover = nil
            self.hoverDrainScheduled = false
            self.stateLock.unlock()
            if let p = item {
                self.sendPacketOnQueue(self.buildPacket(type: 1, nx: p.nx, ny: p.ny, vx: 0, vy: 0))
            }
        }
    }

    func sendScroll(nx: Float, ny: Float, hscroll: Float, vscroll: Float) {
        // Coalesce accumulated wheel deltas if a Wi-Fi send is currently in flight so jitter never causes scroll bursts
        stateLock.lock()
        if let cur = pendingScroll {
            let nh = max(-4.5, min(4.5, cur.h + hscroll))
            let nv = max(-4.5, min(4.5, cur.v + vscroll))
            pendingScroll = (nx, ny, nh, nv)
        } else {
            pendingScroll = (nx, ny, hscroll, vscroll)
        }
        let shouldSchedule = !scrollDrainScheduled
        scrollDrainScheduled = true
        stateLock.unlock()
        guard shouldSchedule else { return }
        queue.async { [weak self] in
            guard let self = self else { return }
            self.stateLock.lock()
            let item = self.pendingScroll
            self.pendingScroll = nil
            self.scrollDrainScheduled = false
            self.stateLock.unlock()
            if let s = item {
                self.sendPacketOnQueue(self.buildPacket(type: 2, nx: s.nx, ny: s.ny, vx: s.h, vy: s.v))
            }
        }
    }

    func sendRightClick(nx: Float, ny: Float) {
        cancelPendingHover()
        let pkt = buildPacket(type: 3, nx: nx, ny: ny, vx: 0, vy: 0)
        queue.async { [weak self] in
            self?.sendPacketOnQueue(pkt)
        }
    }
}

// MARK: - MPEG-TS Demuxer (Video PID 0x1011 H.264 + Audio PID 0x1100 LPCM)

final class WFDTSStreamDemuxer {
    private weak var displayLayer: AVSampleBufferDisplayLayer?
    let audioPlayer = LPCMAudioPlayer()
    var onVideoDimensionsChanged: ((Int, Int) -> Void)?
    var onLayerFailed: (() -> Void)?
    private var videoPESBuffer = [UInt8]()
    private var audioPESBuffer = [UInt8]()
    private var sps: [UInt8]?
    private var pps: [UInt8]?
    private var formatDesc: CMVideoFormatDescription?
    private var pendingLayerFlush = false
    private(set) var streamWidth: Int = 1920
    private(set) var streamHeight: Int = 1080
    private(set) var decodedFrames: Int = 0
    private(set) var decodedAudioPackets: Int = 0
    private(set) var totalBytes: Int = 0

    init(displayLayer: AVSampleBufferDisplayLayer) {
        self.displayLayer = displayLayer
    }

    func stop() {
        audioPlayer.stop()
    }

    func feedRTPPayload(_ tsBytes: ArraySlice<UInt8>) {
        totalBytes += tsBytes.count
        var idx = tsBytes.startIndex
        while idx < tsBytes.endIndex && tsBytes[idx] != 0x47 {
            idx += 1
        }
        while idx + 188 <= tsBytes.endIndex {
            if tsBytes[idx] != 0x47 {
                idx += 1
                continue
            }
            let b1 = tsBytes[idx + 1]
            let b2 = tsBytes[idx + 2]
            let b3 = tsBytes[idx + 3]
            let pusi = (b1 & 0x40) != 0
            let pid = (Int(b1 & 0x1F) << 8) | Int(b2)
            let afc = (Int(b3) >> 4) & 0x03

            if (afc & 0x01) != 0 {
                var payloadOffset = 4
                if (afc & 0x02) != 0 {
                    let adaptLen = Int(tsBytes[idx + 4])
                    payloadOffset = 5 + adaptLen
                }
                if payloadOffset < 188 {
                    let payload = tsBytes[(idx + payloadOffset)..<(idx + 188)]
                    if pid == 0x1011 {
                        if pusi {
                            if !videoPESBuffer.isEmpty {
                                processVideoPES(videoPESBuffer)
                                videoPESBuffer.removeAll(keepingCapacity: true)
                            }
                            videoPESBuffer.append(contentsOf: payload)
                        } else if !videoPESBuffer.isEmpty {
                            videoPESBuffer.append(contentsOf: payload)
                        }
                        // Zero-Delay PES Flush: Samsung's TSPacketizer writes exact 16-bit PES_packet_length
                        // at bytes [4..5] for frames < 64KB and pads the last TS packet of each frame.
                        // Flushing immediately here eliminates 16.7-33.3ms of frame latency and prevents
                        // the final frame of scrolls/animations from stalling until the next frame arrives.
                        if videoPESBuffer.count >= 6 {
                            let pesPayloadLen = (Int(videoPESBuffer[4]) << 8) | Int(videoPESBuffer[5])
                            if pesPayloadLen > 0 && videoPESBuffer.count >= 6 + pesPayloadLen {
                                processVideoPES(videoPESBuffer)
                                videoPESBuffer.removeAll(keepingCapacity: true)
                            }
                        }
                    } else if pid == 0x1100 {
                        if pusi {
                            if !audioPESBuffer.isEmpty {
                                processAudioPES(audioPESBuffer)
                                audioPESBuffer.removeAll(keepingCapacity: true)
                            }
                            audioPESBuffer.append(contentsOf: payload)
                        } else if !audioPESBuffer.isEmpty {
                            audioPESBuffer.append(contentsOf: payload)
                        }
                        if audioPESBuffer.count >= 6 {
                            let pesPayloadLen = (Int(audioPESBuffer[4]) << 8) | Int(audioPESBuffer[5])
                            if pesPayloadLen > 0 && audioPESBuffer.count >= 6 + pesPayloadLen {
                                processAudioPES(audioPESBuffer)
                                audioPESBuffer.removeAll(keepingCapacity: true)
                            }
                        }
                    }
                }
            }
            idx += 188
        }
    }

    private func processAudioPES(_ pes: [UInt8]) {
        guard pes.count > 14 else { return }
        guard pes[0] == 0x00 && pes[1] == 0x00 && pes[2] == 0x01 else { return }
        let pesPayloadLen = (Int(pes[4]) << 8) | Int(pes[5])
        let pesEnd = (pesPayloadLen > 0) ? min(pes.count, 6 + pesPayloadLen) : pes.count
        let pesHdrLen = Int(pes[8])
        // After 9-byte fixed PES header + pesHdrLen comes the 4-byte WFD LPCM sub-header (0xA0 0x06 0x00 0x11)
        let pcmStart = 9 + pesHdrLen + 4
        guard pcmStart + 4 <= pesEnd else { return }
        let alignedCount = ((pesEnd - pcmStart) / 4) * 4
        guard alignedCount > 0 else { return }
        decodedAudioPackets += 1
        audioPlayer.enqueueLPCM(Array(pes[pcmStart..<(pcmStart + alignedCount)]))
    }

    private func processVideoPES(_ pes: [UInt8]) {
        guard pes.count > 9 else { return }
        var esOffset = 0
        if pes[0] == 0x00 && pes[1] == 0x00 && pes[2] == 0x01 {
            let hdrLen = Int(pes[8])
            esOffset = 9 + hdrLen
        }
        guard esOffset < pes.count else { return }

        var nalRanges = [(start: Int, end: Int)]()
        var i = esOffset
        let end = pes.count
        var currentNALStart: Int?

        while i + 3 <= end {
            if pes[i] == 0x00 && pes[i + 1] == 0x00 {
                if pes[i + 2] == 0x01 {
                    if let s = currentNALStart, i > s {
                        var nalEnd = i
                        if nalEnd > s && pes[nalEnd - 1] == 0x00 {
                            nalEnd -= 1
                        }
                        nalRanges.append((s, nalEnd))
                    }
                    currentNALStart = i + 3
                    i += 3
                    continue
                } else if i + 4 <= end && pes[i + 2] == 0x00 && pes[i + 3] == 0x01 {
                    if let s = currentNALStart, i > s {
                        nalRanges.append((s, i))
                    }
                    currentNALStart = i + 4
                    i += 4
                    continue
                }
            }
            i += 1
        }
        if let s = currentNALStart, s < end {
            nalRanges.append((s, end))
        }

        var vclNALs = [[UInt8]]()
        var formatUpdated = false

        for r in nalRanges where r.end > r.start {
            let nalType = pes[r.start] & 0x1F
            if nalType == 7 {
                let newSPS = Array(pes[r.start..<r.end])
                if sps != newSPS {
                    sps = newSPS
                    formatUpdated = true
                }
            } else if nalType == 8 {
                let newPPS = Array(pes[r.start..<r.end])
                if pps != newPPS {
                    pps = newPPS
                    formatUpdated = true
                }
            } else if nalType == 5 || nalType == 1 {
                vclNALs.append(Array(pes[r.start..<r.end]))
            }
        }

        if formatUpdated {
            pendingLayerFlush = true
        }

        if (formatUpdated || formatDesc == nil), let spsBytes = sps, let ppsBytes = pps {
            spsBytes.withUnsafeBufferPointer { spsBuf in
                ppsBytes.withUnsafeBufferPointer { ppsBuf in
                    guard let spsPtr = spsBuf.baseAddress, let ppsPtr = ppsBuf.baseAddress else { return }
                    let pointers: [UnsafePointer<UInt8>] = [spsPtr, ppsPtr]
                    let sizes: [Int] = [spsBytes.count, ppsBytes.count]
                    var desc: CMFormatDescription?
                    let status = CMVideoFormatDescriptionCreateFromH264ParameterSets(
                        allocator: kCFAllocatorDefault,
                        parameterSetCount: 2,
                        parameterSetPointers: pointers,
                        parameterSetSizes: sizes,
                        nalUnitHeaderLength: 4,
                        formatDescriptionOut: &desc
                    )
                    if status == noErr, let validDesc = desc {
                        self.formatDesc = validDesc
                        let dims = CMVideoFormatDescriptionGetDimensions(validDesc)
                        let w = Int(dims.width)
                        let h = Int(dims.height)
                        if w > 0 && h > 0 && (w != self.streamWidth || h != self.streamHeight) {
                            self.streamWidth = w
                            self.streamHeight = h
                            let cb = self.onVideoDimensionsChanged
                            DispatchQueue.main.async {
                                cb?(w, h)
                            }
                        }
                    }
                }
            }
        }

        guard !vclNALs.isEmpty, let fmt = formatDesc else { return }

        var avccData = [UInt8]()
        for nal in vclNALs {
            var lenBE = UInt32(nal.count).bigEndian
            withUnsafeBytes(of: &lenBE) { avccData.append(contentsOf: $0) }
            avccData.append(contentsOf: nal)
        }

        var blockBuf: CMBlockBuffer?
        let createStatus = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault,
            memoryBlock: nil,
            blockLength: avccData.count,
            blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil,
            offsetToData: 0,
            dataLength: avccData.count,
            flags: 0,
            blockBufferOut: &blockBuf
        )
        guard createStatus == kCMBlockBufferNoErr, let validBlock = blockBuf else { return }

        let replaceStatus = avccData.withUnsafeBytes { rawBuf -> OSStatus in
            guard let base = rawBuf.baseAddress else { return -1 }
            return CMBlockBufferReplaceDataBytes(
                with: base,
                blockBuffer: validBlock,
                offsetIntoDestination: 0,
                dataLength: avccData.count
            )
        }
        guard replaceStatus == kCMBlockBufferNoErr else { return }

        var sampleBuf: CMSampleBuffer?
        let sampleSizeArray = [avccData.count]
        var timing = CMSampleTimingInfo(
            duration: CMTime(value: 1, timescale: 60),
            presentationTimeStamp: CMTime(value: Int64(decodedFrames), timescale: 60),
            decodeTimeStamp: .invalid
        )
        let sbStatus = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault,
            dataBuffer: validBlock,
            formatDescription: fmt,
            sampleCount: 1,
            sampleTimingEntryCount: 1,
            sampleTimingArray: &timing,
            sampleSizeEntryCount: 1,
            sampleSizeArray: sampleSizeArray,
            sampleBufferOut: &sampleBuf
        )
        guard sbStatus == noErr, let validSample = sampleBuf else { return }

        if let attachments = CMSampleBufferGetSampleAttachmentsArray(validSample, createIfNecessary: true),
           CFArrayGetCount(attachments) > 0,
           let rawDict = CFArrayGetValueAtIndex(attachments, 0) {
            let dict = Unmanaged<CFMutableDictionary>.fromOpaque(rawDict).takeUnretainedValue()
            CFDictionarySetValue(
                dict,
                Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                Unmanaged.passUnretained(kCFBooleanTrue).toOpaque()
            )
        }

        decodedFrames += 1
        // Enqueue directly on the high-priority RTP demuxer thread (AVSampleBufferDisplayLayer.enqueue is thread-safe)
        // so Main-Thread UI / mouse events NEVER delay or stutter video frames!
        if let layer = self.displayLayer {
            let layerFailed = (layer.status == .failed)
            if layerFailed || pendingLayerFlush {
                pendingLayerFlush = false
                layer.flush()
                if layerFailed {
                    onLayerFailed?()
                }
            }
            layer.enqueue(validSample)
        }
    }
}

// MARK: - Interactive DeX Desktop Video View (Mouse / Trackpad / Keyboard -> UIBC)

final class DeXInteractiveView: NSView, NSTextInputClient {
    let displayLayer = AVSampleBufferDisplayLayer()
    weak var uibc: UIBCClient?
    weak var daemonInput: DaemonInputClient?
    var onSpecialKeyEvent: ((Int) -> Void)?
    var onRightClick: ((Int, Int) -> Void)?
    var onCommitTextSync: ((Int, String) -> Void)?
    var onCommandShortcut: ((String) -> Void)?
    var onFilesDropped: (([URL]) -> Void)?

    var isPhoneMirrorMode = false
    var isWifiLAN = false
    var phoneDisplayWidth: CGFloat = 1248.0
    var phoneDisplayHeight: CGFloat = 1972.0
    var streamWidth: CGFloat = 1920.0
    var streamHeight: CGFloat = 1080.0

    private var hoverTrackingArea: NSTrackingArea?
    private var lastHoverTime: TimeInterval = 0
    private var lastHoverNX: Float = -1
    private var lastHoverNY: Float = -1
    private var isPrimaryMouseDown = false
    private var lastMouseButtonTime: TimeInterval = 0
    private var lastDragTime: TimeInterval = 0
    private var isScrollDragging = false
    private var scrollCurrentX: Double = 960.0
    private var scrollCurrentY: Double = 540.0
    private var scrollVelX: Double = 0.0
    private var scrollVelY: Double = 0.0
    private var lastScrollSendTime: TimeInterval = 0
    private var lastSignificantScrollTime: TimeInterval = 0
    private var scrollEndWorkItem: DispatchWorkItem?

    // Trackpad 2-finger Pinch-to-Zoom state
    private var isPinching = false
    private var pinchCenterX: Double = 960.0
    private var pinchCenterY: Double = 540.0
    private var pinchSpan: Double = 140.0
    private var pinchEndWorkItem: DispatchWorkItem?

    // NSTextInputClient state for macOS Vietnamese Telex/VNI, OpenKey/EVKey, and Unicode IME
    private var markedTextStorage: String = ""
    private var displayedMarkedText: String = ""
    private var markedSelectedRange: NSRange = NSRange(location: NSNotFound, length: 0)
    private var handledByInputContext = false
    private let textDispatchQueue = DispatchQueue(label: "com.fold8.dex.textinput", qos: .userInteractive)

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        let scale = NSScreen.main?.backingScaleFactor ?? 2.0
        layer?.contentsScale = scale
        layer?.masksToBounds = true
        layer?.backgroundColor = NSColor.black.cgColor
        displayLayer.contentsScale = scale
        displayLayer.videoGravity = .resizeAspect
        displayLayer.backgroundColor = NSColor.black.cgColor
        displayLayer.magnificationFilter = .linear
        displayLayer.minificationFilter = .trilinear
        displayLayer.allowsEdgeAntialiasing = false
        displayLayer.shouldRasterize = false
        displayLayer.preventsDisplaySleepDuringVideoPlayback = true
        layer?.addSublayer(displayLayer)
        registerForDraggedTypes([.fileURL])
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        updateLayerBackingScale()
    }

    override func viewDidChangeBackingProperties() {
        super.viewDidChangeBackingProperties()
        updateLayerBackingScale()
    }

    private func updateLayerBackingScale() {
        let scale = window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2.0
        layer?.contentsScale = scale
        displayLayer.contentsScale = scale
    }

    override func layout() {
        super.layout()
        updateLayerBackingScale()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        let bw = max(1.0, bounds.width)
        let bh = max(1.0, bounds.height)
        let sw = max(1.0, streamWidth)
        let sh = max(1.0, streamHeight)
        let wfdAspect: CGFloat = sw / sh
        let phoneAspect = max(0.2, phoneDisplayWidth / max(1.0, phoneDisplayHeight))
        if isPhoneMirrorMode && abs(phoneAspect - wfdAspect) > 0.02 {
            let viewAspect = bw / bh
            let phoneRect: NSRect
            if viewAspect > phoneAspect {
                let pw = bh * phoneAspect
                phoneRect = NSRect(x: (bw - pw) / 2.0, y: 0, width: pw, height: bh)
            } else {
                let ph = bw / phoneAspect
                phoneRect = NSRect(x: 0, y: (bh - ph) / 2.0, width: bw, height: ph)
            }
            if phoneAspect < wfdAspect {
                // Pillarbox crop (e.g. portrait phone inside 16:9 WFD)
                let layerH = phoneRect.height
                let layerW = layerH * wfdAspect
                let layerX = phoneRect.midX - (layerW / 2.0)
                let layerY = phoneRect.minY
                displayLayer.frame = NSRect(x: layerX, y: layerY, width: layerW, height: layerH)
            } else {
                // Letterbox crop (e.g. wide 19.5:9 / 20:9 landscape phone inside 16:9 WFD)
                let layerW = phoneRect.width
                let layerH = layerW / wfdAspect
                let layerX = phoneRect.minX
                let layerY = phoneRect.midY - (layerH / 2.0)
                displayLayer.frame = NSRect(x: layerX, y: layerY, width: layerW, height: layerH)
            }
        } else {
            displayLayer.frame = bounds
        }
        CATransaction.commit()
    }

    override var acceptsFirstResponder: Bool { true }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let existing = hoverTrackingArea {
            removeTrackingArea(existing)
        }
        let area = NSTrackingArea(
            rect: bounds,
            options: [.mouseEnteredAndExited, .mouseMoved, .activeInKeyWindow, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        hoverTrackingArea = area
    }

    private func normalizedDisplayCoordinates(for event: NSEvent) -> (nx: Float, ny: Float) {
        let pt = convert(event.locationInWindow, from: nil)
        let bw = max(1.0, bounds.width)
        let bh = max(1.0, bounds.height)
        let sw = max(1.0, streamWidth)
        let sh = max(1.0, streamHeight)
        let wfdAspect: CGFloat = sw / sh
        let phoneAspect = max(0.2, phoneDisplayWidth / max(1.0, phoneDisplayHeight))

        let contentRect: NSRect
        if isPhoneMirrorMode && abs(phoneAspect - wfdAspect) > 0.02 {
            let viewAspect = bw / bh
            if viewAspect > phoneAspect {
                let pw = bh * phoneAspect
                contentRect = NSRect(x: (bw - pw) / 2.0, y: 0, width: pw, height: bh)
            } else {
                let ph = bw / phoneAspect
                contentRect = NSRect(x: 0, y: (bh - ph) / 2.0, width: bw, height: ph)
            }
        } else {
            let currentAspect = bw / bh
            if currentAspect > wfdAspect {
                let vw = bh * wfdAspect
                contentRect = NSRect(x: (bw - vw) / 2.0, y: 0, width: vw, height: bh)
            } else {
                let vh = bw / wfdAspect
                contentRect = NSRect(x: 0, y: (bh - vh) / 2.0, width: bw, height: vh)
            }
        }
        let nx = max(0.0, min(1.0, (pt.x - contentRect.minX) / max(1.0, contentRect.width)))
        let ny = max(0.0, min(1.0, 1.0 - ((pt.y - contentRect.minY) / max(1.0, contentRect.height))))
        return (Float(nx), Float(ny))
    }

    override func mouseMoved(with event: NSEvent) {
        super.mouseMoved(with: event)
        // Only send desktop hover cursor (ACTION_HOVER_MOVE) in DeX desktop mode;
        // Phone Mirror (Display 0) is touch-first and 60Hz mouse hover causes HOVER_ENTER/EXIT churn against UIBC touch.
        guard !isPhoneMirrorMode else { return }
        guard let input = daemonInput, !isPrimaryMouseDown, !isScrollDragging, !isPinching else { return }
        guard window?.isKeyWindow == true else { return }
        let now = ProcessInfo.processInfo.systemUptime
        // Suppress hover briefly after clicks/releases so INPT hover never races with UIBC clicks over Wi-Fi
        if now - lastMouseButtonTime < 0.08 { return }
        let minInterval: TimeInterval = isWifiLAN ? 0.032 : 0.016
        if now - lastHoverTime < minInterval { return }
        let p = normalizedDisplayCoordinates(for: event)
        let minDelta: Float = isWifiLAN ? 0.0015 : 0.0005
        if abs(p.nx - lastHoverNX) < minDelta && abs(p.ny - lastHoverNY) < minDelta { return }
        lastHoverTime = now
        lastHoverNX = p.nx
        lastHoverNY = p.ny
        input.sendHover(nx: p.nx, ny: p.ny)
    }

    private var activeXBounds: (min: Double, max: Double) {
        let sw = Double(max(1.0, streamWidth))
        let sh = Double(max(1.0, streamHeight))
        let wfdAspect = CGFloat(sw / sh)
        let phoneAspect = max(0.2, phoneDisplayWidth / max(1.0, phoneDisplayHeight))
        if isPhoneMirrorMode && phoneAspect < wfdAspect {
            let realW = sh * Double(phoneAspect)
            let pillar = (sw - realW) / 2.0
            return (pillar + 20.0, sw - pillar - 20.0)
        }
        return (40.0, sw - 40.0)
    }

    private func dexCoordinates(for event: NSEvent) -> (x: Int, y: Int) {
        let pt = convert(event.locationInWindow, from: nil)
        let bw = max(1.0, bounds.width)
        let bh = max(1.0, bounds.height)
        let sw = max(1.0, streamWidth)
        let sh = max(1.0, streamHeight)
        let targetAspect: CGFloat = sw / sh
        let phoneAspect = max(0.2, phoneDisplayWidth / max(1.0, phoneDisplayHeight))

        var videoRect = bounds
        if isPhoneMirrorMode && phoneAspect < targetAspect {
            videoRect = displayLayer.frame
        } else {
            let currentAspect = bw / bh
            if currentAspect > targetAspect {
                let vw = bh * targetAspect
                videoRect = NSRect(x: (bw - vw) / 2.0, y: 0, width: vw, height: bh)
            } else {
                let vh = bw / targetAspect
                videoRect = NSRect(x: 0, y: (bh - vh) / 2.0, width: bw, height: vh)
            }
        }

        let normX = (pt.x - videoRect.minX) / max(1.0, videoRect.width)
        let normY = 1.0 - ((pt.y - videoRect.minY) / max(1.0, videoRect.height))

        let maxW = max(1, Int(sw) - 1)
        let maxH = max(1, Int(sh) - 1)
        let dx = max(0, min(maxW, Int(normX * sw)))
        let dy = max(0, min(maxH, Int(normY * sh)))
        return (dx, dy)
    }

    private func finishScrollDragIfNeeded() {
        scrollEndWorkItem?.cancel()
        scrollEndWorkItem = nil
        guard isScrollDragging else { return }
        isScrollDragging = false
        let now = ProcessInfo.processInfo.systemUptime
        let xb = activeXBounds
        let maxH = Double(max(100.0, streamHeight - 40.0))
        // Preserve swipe velocity at finger lift-off so Android's VelocityTracker triggers OverScroller inertia fling
        if (now - lastSignificantScrollTime) < 0.085 && hypot(scrollVelX, scrollVelY) >= 4.0 {
            let step1X = max(xb.min, min(xb.max, scrollCurrentX + scrollVelX * 0.65))
            let step1Y = max(40.0, min(maxH, scrollCurrentY + scrollVelY * 0.65))
            let step2X = max(xb.min, min(xb.max, step1X + scrollVelX * 0.65))
            let step2Y = max(40.0, min(maxH, step1Y + scrollVelY * 0.65))
            uibc?.sendTouch(action: 2, x: Int(round(step1X)), y: Int(round(step1Y)))
            uibc?.sendTouch(action: 1, x: Int(round(step2X)), y: Int(round(step2Y)))
        } else {
            uibc?.sendTouch(action: 1, x: Int(round(scrollCurrentX)), y: Int(round(scrollCurrentY)))
        }
        scrollVelX = 0.0
        scrollVelY = 0.0
    }

    private func finishPinchIfNeeded() {
        pinchEndWorkItem?.cancel()
        pinchEndWorkItem = nil
        guard isPinching else { return }
        isPinching = false
        let xb = activeXBounds
        let minX = Int(round(xb.min))
        let maxX = Int(round(xb.max))
        let maxY = max(100, Int(streamHeight) - 20)
        let cx = Int(round(pinchCenterX))
        let cy = Int(round(pinchCenterY))
        let half = Int(round(pinchSpan))
        uibc?.sendMultiTouch(
            action: 1,
            p0: (max(minX, cx - half), max(20, cy - half)),
            p1: (min(maxX, cx + half), min(maxY, cy + half))
        )
    }

    override func mouseDown(with event: NSEvent) {
        finishScrollDragIfNeeded()
        finishPinchIfNeeded()
        resetMarkedComposition()
        isPrimaryMouseDown = true
        lastMouseButtonTime = ProcessInfo.processInfo.systemUptime
        daemonInput?.cancelPendingHover()
        if isPhoneMirrorMode { daemonInput?.sendUserActivityPokeThrottled() }
        window?.makeFirstResponder(self)
        let c = dexCoordinates(for: event)
        uibc?.sendTouch(action: 0, x: c.x, y: c.y)
    }

    override func mouseDragged(with event: NSEvent) {
        let now = ProcessInfo.processInfo.systemUptime
        let minInterval: TimeInterval = isWifiLAN ? 0.014 : 0.006
        if now - lastDragTime < minInterval { return }
        lastDragTime = now
        if isPhoneMirrorMode { daemonInput?.sendUserActivityPokeThrottled() }
        let c = dexCoordinates(for: event)
        uibc?.sendTouchMoveCoalesced(x: c.x, y: c.y)
    }

    override func mouseUp(with event: NSEvent) {
        isPrimaryMouseDown = false
        lastMouseButtonTime = ProcessInfo.processInfo.systemUptime
        let c = dexCoordinates(for: event)
        uibc?.sendTouch(action: 1, x: c.x, y: c.y)
    }

    override func rightMouseDown(with event: NSEvent) {
        finishScrollDragIfNeeded()
        finishPinchIfNeeded()
        resetMarkedComposition()
        if isPhoneMirrorMode || event.modifierFlags.contains(.command) {
            onSpecialKeyEvent?(4) // Phone Mirror Right-Click or Cmd + Right-Click -> Android BACK
            return
        }
        let c = dexCoordinates(for: event)
        if let rc = onRightClick {
            rc(c.x, c.y) // Native DeX Desktop Right-Click Context Menu
        } else {
            onSpecialKeyEvent?(4)
        }
    }

    override func otherMouseDown(with event: NSEvent) {
        finishScrollDragIfNeeded()
        finishPinchIfNeeded()
        onSpecialKeyEvent?(4) // Middle click / Mouse side button -> Android BACK
    }

    override func magnify(with event: NSEvent) {
        finishScrollDragIfNeeded()
        if event.phase == .ended || event.phase == .cancelled {
            finishPinchIfNeeded()
            return
        }

        let xb = activeXBounds
        let minX = Int(round(xb.min))
        let maxX = Int(round(xb.max))
        let sh = Int(max(200.0, streamHeight))
        let maxY = sh - 20
        let maxSpan = max(80.0, (xb.max - xb.min) * 0.42)

        if !isPinching {
            let c = dexCoordinates(for: event)
            pinchCenterX = max(xb.min + 60.0, min(xb.max - 60.0, Double(c.x)))
            pinchCenterY = Double(max(180, min(sh - 180, c.y)))
            pinchSpan = min(130.0, maxSpan * 0.6)
            isPinching = true
            let cx = Int(round(pinchCenterX))
            let cy = Int(round(pinchCenterY))
            let half = Int(round(pinchSpan))
            uibc?.sendMultiTouch(
                action: 0,
                p0: (max(minX, cx - half), max(20, cy - half)),
                p1: (min(maxX, cx + half), min(maxY, cy + half))
            )
        }

        pinchSpan = max(30.0, min(maxSpan, pinchSpan * (1.0 + Double(event.magnification) * 1.35)))
        let cx = Int(round(pinchCenterX))
        let cy = Int(round(pinchCenterY))
        let half = Int(round(pinchSpan))
        uibc?.sendMultiTouch(
            action: 2,
            p0: (max(minX, cx - half), max(20, cy - half)),
            p1: (min(maxX, cx + half), min(maxY, cy + half))
        )

        pinchEndWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.finishPinchIfNeeded()
        }
        pinchEndWorkItem = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35, execute: work)
    }

    override func scrollWheel(with event: NSEvent) {
        // Physical mouse wheel detection:
        // Standard notched mice report !hasPreciseScrollingDeltas; Logitech MX Master / Logi Options+ / Mos / SmoothScroll
        // report hasPreciseScrollingDeltas == true with empty phase & momentumPhase.
        // Only Apple Trackpad / Magic Mouse gestures have non-empty phase or momentumPhase.
        let isPhysicalMouseWheel = !event.hasPreciseScrollingDeltas || (event.phase.isEmpty && event.momentumPhase.isEmpty)
        if isPhysicalMouseWheel {
            finishScrollDragIfNeeded()
            func normalizeWheelDelta(_ raw: Double, precise: Bool) -> Float {
                guard abs(raw) >= 0.01 else { return 0 }
                let sign: Double = raw >= 0 ? 1.0 : -1.0
                let mag = abs(raw)
                if precise {
                    // Pixel-based smooth physical wheel (Logi Options+, Mos, high-res free-spin)
                    let scaled = min(3.5, max(0.08, mag / 26.0))
                    return Float(sign * scaled)
                } else {
                    // Discrete line-notched wheel: proportional scaling without over-amplifying small ticks
                    let scaled = (mag < 0.5) ? (mag * 1.2) : min(3.5, 0.55 + log2(1.0 + mag) * 0.78)
                    return Float(sign * scaled)
                }
            }
            let precise = event.hasPreciseScrollingDeltas
            let vscroll = normalizeWheelDelta(Double(event.scrollingDeltaY), precise: precise)
            let hscroll = normalizeWheelDelta(-Double(event.scrollingDeltaX), precise: precise)
            guard vscroll != 0 || hscroll != 0 else { return }
            let p = normalizedDisplayCoordinates(for: event)
            if let input = daemonInput {
                input.sendScroll(nx: p.nx, ny: p.ny, hscroll: hscroll, vscroll: vscroll)
                return
            }
        }

        // Precision Trackpad: Trigger velocity-preserved lift-off as soon as fingers release so Android's native 60fps OverScroller flings smoothly
        if !event.momentumPhase.isEmpty {
            finishScrollDragIfNeeded()
            return
        }

        if event.phase == .ended || event.phase == .cancelled {
            finishScrollDragIfNeeded()
            return
        }

        if event.phase == .mayBegin && abs(event.scrollingDeltaX) < 0.1 && abs(event.scrollingDeltaY) < 0.1 {
            return
        }

        let scale: Double = event.hasPreciseScrollingDeltas ? 2.05 : 36.0
        let dx = Double(event.scrollingDeltaX) * scale
        let dy = Double(event.scrollingDeltaY) * scale
        let hypotLen = hypot(dx, dy)
        guard hypotLen >= 0.25 else { return }

        let now = ProcessInfo.processInfo.systemUptime
        let xb = activeXBounds
        let sh = Double(max(200.0, streamHeight))
        let minY = 40.0
        let maxY = sh - 40.0

        if !isScrollDragging {
            let anchor = dexCoordinates(for: event)
            let startX = max(xb.min + 30.0, min(xb.max - 30.0, Double(anchor.x)))
            let startY = max(80.0, min(sh - 80.0, Double(anchor.y)))
            isScrollDragging = true
            scrollVelX = dx
            scrollVelY = dy
            lastSignificantScrollTime = now

            // 1. Send ACTION_DOWN at the current mouse cursor location
            uibc?.sendTouch(action: 0, x: Int(round(startX)), y: Int(round(startY)))

            // 2. Send a 12px touch-slop primer ACTION_MOVE so Android enters scroll drag state immediately
            let ux = dx / hypotLen
            let uy = dy / hypotLen
            let primerX = max(xb.min, min(xb.max, startX + ux * 12.0))
            let primerY = max(minY, min(maxY, startY + uy * 12.0))
            uibc?.sendTouch(action: 2, x: Int(round(primerX)), y: Int(round(primerY)))

            // 3. Apply the initial scroll delta immediately
            scrollCurrentX = max(xb.min, min(xb.max, primerX + dx))
            scrollCurrentY = max(minY, min(maxY, primerY + dy))
            uibc?.sendTouch(action: 2, x: Int(round(scrollCurrentX)), y: Int(round(scrollCurrentY)))
            lastScrollSendTime = now
        } else {
            if hypotLen >= 3.0 {
                scrollVelX = scrollVelX * 0.35 + dx * 0.65
                scrollVelY = scrollVelY * 0.35 + dy * 0.65
                lastSignificantScrollTime = now
            }

            var nextX = scrollCurrentX + dx
            var nextY = scrollCurrentY + dy

            // Seamlessly wrap around if a long continuous scroll approaches the display edge
            if nextX < (xb.min + 20.0) || nextX > (xb.max - 20.0) || nextY < 65.0 || nextY > (sh - 65.0) {
                uibc?.sendTouch(action: 1, x: Int(round(scrollCurrentX)), y: Int(round(scrollCurrentY)))
                let anchor = dexCoordinates(for: event)
                let resetX = max(xb.min + 45.0, min(xb.max - 45.0, Double(anchor.x)))
                let resetY = max(120.0, min(sh - 120.0, Double(anchor.y)))
                uibc?.sendTouch(action: 0, x: Int(round(resetX)), y: Int(round(resetY)))
                let ux = dx / hypotLen
                let uy = dy / hypotLen
                let primerX = max(xb.min, min(xb.max, resetX + ux * 12.0))
                let primerY = max(minY, min(maxY, resetY + uy * 12.0))
                uibc?.sendTouch(action: 2, x: Int(round(primerX)), y: Int(round(primerY)))
                nextX = primerX + dx
                nextY = primerY + dy
            }

            scrollCurrentX = max(xb.min, min(xb.max, nextX))
            scrollCurrentY = max(minY, min(maxY, nextY))

            if !event.hasPreciseScrollingDeltas || (now - lastScrollSendTime >= 0.005) {
                lastScrollSendTime = now
                uibc?.sendTouch(action: 2, x: Int(round(scrollCurrentX)), y: Int(round(scrollCurrentY)))
            }
        }

        scrollEndWorkItem?.cancel()
        let timeout: TimeInterval = event.phase.isEmpty ? 0.12 : 0.35
        let work = DispatchWorkItem { [weak self] in
            self?.finishScrollDragIfNeeded()
        }
        scrollEndWorkItem = work
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout, execute: work)
    }

    // MARK: - Drag & Drop File Transfer (Finder -> DeX /sdcard/Download)

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        if let urls = sender.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL],
           !urls.isEmpty {
            layer?.borderWidth = 3.0
            layer?.borderColor = NSColor(calibratedRed: 37.0/255.0, green: 99.0/255.0, blue: 235.0/255.0, alpha: 0.95).cgColor
            return .copy
        }
        return []
    }

    override func draggingExited(_ sender: NSDraggingInfo?) {
        layer?.borderWidth = 0.0
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        layer?.borderWidth = 0.0
        guard let urls = sender.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL],
              !urls.isEmpty else {
            return false
        }
        onFilesDropped?(urls)
        return true
    }

    // MARK: - Keyboard, macOS Command Shortcuts (Cmd+A/C/V/X/Z), and Vietnamese NSTextInputClient

    private func resetMarkedComposition() {
        inputContext?.discardMarkedText()
        markedTextStorage = ""
        displayedMarkedText = ""
        markedSelectedRange = NSRange(location: NSNotFound, length: 0)
    }

    override func keyDown(with event: NSEvent) {
        if isPhoneMirrorMode { daemonInput?.sendUserActivityPokeThrottled() }
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)

        // Handle macOS Command (⌘) shortcuts -> Universal Clipboard, Continuity & DeX Ctrl shortcuts
        if flags.contains(.command) {
            resetMarkedComposition()
            let keyChar = event.charactersIgnoringModifiers?.lowercased() ?? ""
            if flags.contains(.shift) {
                switch keyChar {
                case "s":
                    onCommandShortcut?("CAPTURE_SCREENSHOT")
                    return
                case "c":
                    onCommandShortcut?("PULL_LATEST_IMAGE")
                    return
                case "u":
                    onCommandShortcut?("HANDOFF_URL_TO_PHONE")
                    return
                default:
                    break
                }
                switch event.keyCode {
                case 1: onCommandShortcut?("CAPTURE_SCREENSHOT"); return // Cmd + Shift + S
                case 8: onCommandShortcut?("PULL_LATEST_IMAGE"); return  // Cmd + Shift + C
                case 32: onCommandShortcut?("HANDOFF_URL_TO_PHONE"); return // Cmd + Shift + U
                default: break
                }
            }
            switch keyChar {
            case "a":
                onCommandShortcut?("SELECT_ALL")
                return
            case "c":
                onCommandShortcut?("COPY")
                return
            case "x":
                onCommandShortcut?("CUT")
                return
            case "v":
                onCommandShortcut?("PASTE")
                return
            case "z":
                onCommandShortcut?(flags.contains(.shift) ? "REDO" : "UNDO")
                return
            case "[":
                onSpecialKeyEvent?(4) // Cmd + [ -> Android BACK
                return
            case "f":
                if flags.contains(.control) {
                    window?.toggleFullScreen(nil)
                    return
                }
            default:
                break
            }
            // Fallback by hardware keyCode when using non-Latin layouts
            switch event.keyCode {
            case 0: onCommandShortcut?("SELECT_ALL"); return
            case 8: onCommandShortcut?("COPY"); return
            case 7: onCommandShortcut?("CUT"); return
            case 9: onCommandShortcut?("PASTE"); return
            case 6: onCommandShortcut?(flags.contains(.shift) ? "REDO" : "UNDO"); return
            case 33: onSpecialKeyEvent?(4); return // Cmd + [ -> Android BACK
            case 3:
                if flags.contains(.control) {
                    window?.toggleFullScreen(nil)
                    return
                }
            default: break
            }
            // Never fall through unhandled Cmd+<key> shortcuts into text insertion / clipboard COMMIT_TEXT
            return
        }

        // Never fall through raw Ctrl+<key> control characters into COMMIT_TEXT
        if flags.contains(.control) {
            return
        }

        // Special navigation / control keys
        switch event.keyCode {
        case 36, 76: // Return / Enter
            resetMarkedComposition()
            enqueueKeyTap(13)
            return
        case 48: // Tab
            resetMarkedComposition()
            enqueueKeyTap(9)
            return
        case 53: // Escape
            resetMarkedComposition()
            enqueueKeyTap(27)
            return
        case 117: // Forward Delete
            resetMarkedComposition()
            onSpecialKeyEvent?(112) // KEYCODE_FORWARD_DEL
            return
        case 115: // Home
            resetMarkedComposition()
            onSpecialKeyEvent?(122) // KEYCODE_MOVE_HOME
            return
        case 119: // End
            resetMarkedComposition()
            onSpecialKeyEvent?(123) // KEYCODE_MOVE_END
            return
        case 116: // Page Up
            resetMarkedComposition()
            onSpecialKeyEvent?(92) // KEYCODE_PAGE_UP
            return
        case 121: // Page Down
            resetMarkedComposition()
            onSpecialKeyEvent?(93) // KEYCODE_PAGE_DOWN
            return
        case 123: // Left Arrow
            resetMarkedComposition()
            onSpecialKeyEvent?(21)
            return
        case 124: // Right Arrow
            resetMarkedComposition()
            onSpecialKeyEvent?(22)
            return
        case 125: // Down Arrow
            resetMarkedComposition()
            onSpecialKeyEvent?(20)
            return
        case 126: // Up Arrow
            resetMarkedComposition()
            onSpecialKeyEvent?(19)
            return
        case 51: // Backspace / Delete
            if markedTextStorage.isEmpty {
                enqueueKeyTap(8)
                return
            }
        default:
            break
        }

        handledByInputContext = false
        if let ctx = inputContext {
            ctx.handleEvent(event)
        }
        if !handledByInputContext {
            interpretKeyEvents([event])
        }
        if !handledByInputContext {
            if event.keyCode == 51 {
                resetMarkedComposition()
                enqueueKeyTap(8)
                return
            }
            if let chars = event.characters, !chars.isEmpty {
                // Filter out macOS Private Use Area function keys (0xF700..0xF8FF) & raw ASCII control bytes
                let printable = String(chars.unicodeScalars.filter { s in
                    s.value >= 32 && s.value != 127 && !(s.value >= 0xF700 && s.value <= 0xF8FF)
                })
                if !printable.isEmpty {
                    syncMarkedDiffToDeX(targetText: printable, extraDelete: 0, isFinalCommit: true)
                }
            }
        }
    }

    override func keyUp(with event: NSEvent) {
        // Key taps and text commits are handled atomically in keyDown / NSTextInputClient
    }

    private func enqueueKeyTap(_ asciiCode: UInt16) {
        textDispatchQueue.async { [weak self] in
            guard let self = self else { return }
            self.uibc?.sendKey(action: 3, key1: asciiCode)
            self.uibc?.sendKey(action: 4, key1: asciiCode)
        }
    }

    private func syncMarkedDiffToDeX(targetText: String, extraDelete: Int, isFinalCommit: Bool) {
        let oldChars = Array(displayedMarkedText)
        let newChars = Array(targetText)

        var common = 0
        let minLen = min(oldChars.count, newChars.count)
        while common < minLen && oldChars[common] == newChars[common] {
            common += 1
        }

        let deleteCount = (oldChars.count - common) + max(0, extraDelete)
        let appendStr = String(newChars[common..<newChars.count])
        displayedMarkedText = isFinalCommit ? "" : targetText

        guard deleteCount > 0 || !appendStr.isEmpty else { return }

        // Fast path: pure single printable ASCII character with no backspace needed
        if deleteCount == 0 && appendStr.count == 1,
           let scalar = appendStr.unicodeScalars.first,
           appendStr.unicodeScalars.count == 1,
           scalar.value >= 32 && scalar.value <= 126 {
            let code = UInt16(scalar.value)
            enqueueKeyTap(code)
            return
        }

        // Fast path: only backspaces needed (e.g. deleting inside marked text)
        if appendStr.isEmpty && deleteCount > 0 {
            textDispatchQueue.async { [weak self] in
                guard let self = self else { return }
                for _ in 0..<deleteCount {
                    self.uibc?.sendKey(action: 3, key1: 8)
                    self.uibc?.sendKey(action: 4, key1: 8)
                }
            }
            return
        }

        // Unicode / Vietnamese accented composition or multi-character commit
        textDispatchQueue.async { [weak self] in
            self?.onCommitTextSync?(deleteCount, appendStr)
        }
    }

    // MARK: - NSTextInputClient Protocol Implementation

    func insertText(_ string: Any, replacementRange: NSRange) {
        handledByInputContext = true
        let committed: String
        if let attr = string as? NSAttributedString {
            committed = attr.string
        } else if let s = string as? String {
            committed = s
        } else {
            committed = ""
        }
        let extraDel = (displayedMarkedText.isEmpty && replacementRange.location != NSNotFound && replacementRange.length > 0)
            ? replacementRange.length : 0
        markedTextStorage = ""
        markedSelectedRange = NSRange(location: NSNotFound, length: 0)
        syncMarkedDiffToDeX(targetText: committed, extraDelete: extraDel, isFinalCommit: true)
    }

    func setMarkedText(_ string: Any, selectedRange: NSRange, replacementRange: NSRange) {
        handledByInputContext = true
        let newMarked: String
        if let attr = string as? NSAttributedString {
            newMarked = attr.string
        } else if let s = string as? String {
            newMarked = s
        } else {
            newMarked = ""
        }
        let extraDel = (displayedMarkedText.isEmpty && replacementRange.location != NSNotFound && replacementRange.length > 0)
            ? replacementRange.length : 0
        markedTextStorage = newMarked
        markedSelectedRange = selectedRange
        syncMarkedDiffToDeX(targetText: newMarked, extraDelete: extraDel, isFinalCommit: false)
    }

    func unmarkText() {
        markedTextStorage = ""
        displayedMarkedText = ""
        markedSelectedRange = NSRange(location: NSNotFound, length: 0)
    }

    func selectedRange() -> NSRange {
        return markedSelectedRange
    }

    func markedRange() -> NSRange {
        if markedTextStorage.isEmpty {
            return NSRange(location: NSNotFound, length: 0)
        }
        return NSRange(location: 0, length: (markedTextStorage as NSString).length)
    }

    func hasMarkedText() -> Bool {
        return !markedTextStorage.isEmpty
    }

    func attributedSubstring(forProposedRange range: NSRange, actualRange: NSRangePointer?) -> NSAttributedString? {
        return nil
    }

    func validAttributesForMarkedText() -> [NSAttributedString.Key] {
        return []
    }

    func firstRect(forCharacterRange range: NSRange, actualRange: NSRangePointer?) -> NSRect {
        guard let win = window else { return .zero }
        let localRect = NSRect(x: bounds.midX, y: bounds.midY, width: 1, height: 20)
        return win.convertToScreen(convert(localRect, to: nil))
    }

    func characterIndex(for point: NSPoint) -> Int {
        return 0
    }
}

// MARK: - Native WFD RTSP + RTP-over-TCP + UIBC Sink Session

final class WFDSinkSession {
    let useWifiLAN: Bool
    let phoneIP: String
    let notifyPhoneIP: String
    let targetWidth: Int
    let targetHeight: Int
    let fps: Int
    let wfdMode: Int
    let foldInnerScreen: Bool
    let alreadyTriggeredOnPhone: Bool
    let authToken: String
    var suppressDisconnectCleanup = false
    let uibc = UIBCClient()
    let daemonInput = DaemonInputClient()
    let demuxer: WFDTSStreamDemuxer
    let onLog: (String) -> Void
    let onStatusUpdate: (String) -> Void
    let onSessionEnded: () -> Void
    let onUSBForwardsCleared: () -> Void
    let runADBCommand: ([String]) -> String
    let sendDaemonCommand: (String) -> String?
    let sendPhoneUDP: (String, String) -> Void

    private var rtspFD: Int32 = -1
    private var rtpServerFD: Int32 = -1
    private var rtpConnFD: Int32 = -1
    private var sessionID: String?
    private var myCSeq: Int = 1
    private let stateLock = NSLock()
    private var _isRunning = false
    private var workerThread: Thread?
    private var keepAliveThread: Thread?

    var isRunning: Bool {
        get { stateLock.lock(); defer { stateLock.unlock() }; return _isRunning }
        set { stateLock.lock(); _isRunning = newValue; stateLock.unlock() }
    }

    init(
        useWifiLAN: Bool,
        phoneIP: String,
        notifyPhoneIP: String = "",
        targetWidth: Int = 1920,
        targetHeight: Int = 1080,
        fps: Int,
        wfdMode: Int = 2,
        foldInnerScreen: Bool = false,
        alreadyTriggeredOnPhone: Bool = false,
        authToken: String = "",
        displayLayer: AVSampleBufferDisplayLayer,
        runADBCommand: @escaping ([String]) -> String,
        sendDaemonCommand: @escaping (String) -> String?,
        sendPhoneUDP: @escaping (String, String) -> Void,
        onLog: @escaping (String) -> Void,
        onStatusUpdate: @escaping (String) -> Void,
        onSessionEnded: @escaping () -> Void,
        onUSBForwardsCleared: @escaping () -> Void = {}
    ) {
        self.useWifiLAN = useWifiLAN
        self.phoneIP = phoneIP
        self.notifyPhoneIP = notifyPhoneIP.isEmpty ? phoneIP : notifyPhoneIP
        self.targetWidth = targetWidth
        self.targetHeight = targetHeight
        self.fps = fps
        self.wfdMode = wfdMode
        self.foldInnerScreen = foldInnerScreen
        self.alreadyTriggeredOnPhone = alreadyTriggeredOnPhone
        self.authToken = authToken
        self.demuxer = WFDTSStreamDemuxer(displayLayer: displayLayer)
        self.runADBCommand = runADBCommand
        self.sendDaemonCommand = sendDaemonCommand
        self.sendPhoneUDP = sendPhoneUDP
        self.onLog = onLog
        self.onStatusUpdate = onStatusUpdate
        self.onSessionEnded = onSessionEnded
        self.onUSBForwardsCleared = onUSBForwardsCleared
        self.demuxer.onLayerFailed = { [weak self] in
            self?.requestIDRKeyframe()
        }
    }

    func start() {
        guard !isRunning else { return }
        isRunning = true
        let thread = Thread { [weak self] in
            autoreleasepool {
                self?.runLoop()
            }
        }
        thread.name = "Fold8WFDThread"
        thread.qualityOfService = .userInteractive
        workerThread = thread
        thread.start()
    }

    func stop() {
        stateLock.lock()
        _isRunning = false
        let cFD = rtpConnFD; rtpConnFD = -1
        let sFD = rtpServerFD; rtpServerFD = -1
        let rFD = rtspFD; rtspFD = -1
        stateLock.unlock()

        demuxer.stop()
        uibc.closeSocket()
        daemonInput.closeSocket()
        if cFD >= 0 { shutdown(cFD, SHUT_RDWR); close(cFD) }
        if sFD >= 0 { shutdown(sFD, SHUT_RDWR); close(sFD) }
        if rFD >= 0 { shutdown(rFD, SHUT_RDWR); close(rFD) }
    }

    private func currentRtspFD() -> Int32 {
        stateLock.lock(); defer { stateLock.unlock() }; return rtspFD
    }

    private func currentRtpConnFD() -> Int32 {
        stateLock.lock(); defer { stateLock.unlock() }; return rtpConnFD
    }

    func sendUnlockTap() {
        let cx = max(1, uibc.streamWidth / 2)
        let cy = max(1, uibc.streamHeight / 2)
        uibc.sendTouch(action: 0, x: cx, y: cy)
        DispatchQueue.global(qos: .userInteractive).asyncAfter(deadline: .now() + 0.045) { [weak self] in
            self?.uibc.sendTouch(action: 1, x: cx, y: cy)
        }
    }

    func requestIDRKeyframe() {
        stateLock.lock()
        let fd = rtspFD
        let sid = sessionID
        let cseq = myCSeq
        if fd >= 0 && sid != nil { myCSeq += 1 }
        stateLock.unlock()
        guard fd >= 0, let validSid = sid else { return }
        let body = "wfd_idr_request\r\n"
        let msg = "SET_PARAMETER rtsp://\(phoneIP)/wfd1.0 RTSP/1.0\r\nCSeq: \(cseq)\r\nSession: \(validSid)\r\nContent-Type: text/parameters\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
        _ = sendAll(fd: fd, bytes: Array(msg.utf8))
    }

    private func startRTSPKeepAliveLoop(initialBuffer: Data) {
        var rtspBuf = initialBuffer
        let kaThread = Thread { [weak self] in
            var tmp = [UInt8](repeating: 0, count: 2048)
            let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])

            func drainBufferedRTSP(fd: Int32) {
                while let range = rtspBuf.range(of: delimiter) {
                    let hdrData = rtspBuf.subdata(in: 0..<range.lowerBound)
                    let hdrStr = String(data: hdrData, encoding: .utf8) ?? ""
                    var cseq = 1
                    var contentLen = 0
                    for line in hdrStr.components(separatedBy: "\r\n") {
                        let low = line.lowercased()
                        if low.hasPrefix("cseq:") {
                            cseq = Int(line.dropFirst(5).trimmingCharacters(in: .whitespaces)) ?? 1
                        } else if low.hasPrefix("content-length:") {
                            contentLen = Int(line.dropFirst(15).trimmingCharacters(in: .whitespaces)) ?? 0
                        }
                    }
                    let totalNeeded = range.upperBound + max(0, contentLen)
                    // Wait for full body before consuming header so split TCP segments never corrupt framing
                    if rtspBuf.count < totalNeeded {
                        break
                    }
                    rtspBuf.removeSubrange(0..<totalNeeded)
                    if hdrStr.hasPrefix("GET_PARAMETER") || hdrStr.hasPrefix("SET_PARAMETER") || hdrStr.hasPrefix("OPTIONS") {
                        let ok = "RTSP/1.0 200 OK\r\nCSeq: \(cseq)\r\n\r\n"
                        _ = sendAll(fd: fd, bytes: Array(ok.utf8))
                    }
                }
            }

            while let self = self, self.isRunning {
                let fd = self.currentRtspFD()
                guard fd >= 0 else { break }
                autoreleasepool {
                    if !rtspBuf.isEmpty {
                        drainBufferedRTSP(fd: fd)
                    }
                    let n = recv(fd, &tmp, tmp.count, 0)
                    if n > 0 {
                        rtspBuf.append(tmp, count: n)
                        drainBufferedRTSP(fd: fd)
                    } else if n == 0 {
                        self.isRunning = false
                    } else {
                        let err = errno
                        if err != EINTR && err != EAGAIN && err != EWOULDBLOCK {
                            self.isRunning = false
                        }
                    }
                }
            }
        }
        kaThread.name = "Fold8RTSPKeepAliveThread"
        kaThread.qualityOfService = .userInitiated
        self.keepAliveThread = kaThread
        kaThread.start()
    }

    private func runLoop() {
        defer {
            stop()
            if !suppressDisconnectCleanup {
                if !notifyPhoneIP.isEmpty && notifyPhoneIP != "127.0.0.1" {
                    sendPhoneUDP(notifyPhoneIP, "MAC_DEX_DISCONNECTED")
                }
                _ = sendDaemonCommand("STOP_WFD_DEX")
                if !useWifiLAN {
                    // Remove only session-scoped tunnels; keep tcp:7240 alive while USB cable remains plugged
                    _ = runADBCommand(["forward", "--remove", "tcp:7236"])
                    _ = runADBCommand(["reverse", "--remove", "tcp:19000"])
                }
            }
            DispatchQueue.main.async { [weak self] in
                self?.onSessionEnded()
            }
        }

        let listenIP = useWifiLAN ? phoneIP : "127.0.0.1"
        let connectHost = useWifiLAN ? phoneIP : "127.0.0.1"

        let srvFD = createTCPListener(port: 19000, acceptTimeoutSec: 12)
        stateLock.lock()
        rtpServerFD = srvFD
        stateLock.unlock()
        guard srvFD >= 0, isRunning else {
            onLog("[Lỗi] Không thể mở cổng TCP 19000 trên Mac để nhận luồng RTP.")
            return
        }

        if !useWifiLAN {
            // Replace only session tunnels without dropping tcp:7240 continuity channel mid-flight
            _ = runADBCommand(["forward", "--remove", "tcp:7236"])
            _ = runADBCommand(["reverse", "--remove", "tcp:19000"])
            _ = runADBCommand(["forward", "tcp:7236", "tcp:7236"])
            _ = runADBCommand(["forward", "tcp:7240", "tcp:7240"])
            _ = runADBCommand(["reverse", "tcp:19000", "tcp:19000"])
        }
        guard isRunning else { return }

        if alreadyTriggeredOnPhone {
            onLog("[+] Nhận tín hiệu trực tiếp từ app Samport trên điện thoại (\(connectHost):7236)!")
            Thread.sleep(forTimeInterval: 0.35)
        } else {
            let effW = (wfdMode == 2) ? targetWidth : 1920
            let effH = (wfdMode == 2) ? targetHeight : 1080
            let effFps = (effW >= 3840) ? 30 : fps
            onLog("[*] Đang kích hoạt engine WFD gốc (mode=\(wfdMode), \(effW)x\(effH)@\(effFps), ip=\(listenIP):7236)...")
            let transportTok = useWifiLAN ? "WIFI" : "USB"
            let foldSuffix = (wfdMode == 0) ? (foldInnerScreen ? ":INNER" : ":OUTER") : ""
            let resSuffix = (wfdMode == 2) ? ":\(effW)x\(effH):\(transportTok)" : "\(foldSuffix):\(transportTok)"
            let authSuffix = authToken.isEmpty ? "" : ":AUTH=\(authToken)"
            let startCmd = "START_WFD_DEX:\(listenIP):\(wfdMode)\(resSuffix)\(authSuffix)"
            SamportLogger.shared.log("WFD", "Sending \(startCmd)")
            let daemonResp = sendDaemonCommand(startCmd)
            guard isRunning else { return }
            if let r = daemonResp, r.hasPrefix("OK:STARTED:") {
                SamportLogger.shared.log("WFD", "Daemon started WFD: \(r)")
                Thread.sleep(forTimeInterval: 0.55)
            } else if let r = daemonResp, (r.hasPrefix("ERR:PHONE_NOT_READY") || r.hasPrefix("AUTH_REQUIRED:")) {
                SamportLogger.shared.log("WFD", "Session gated by phone: \(r)")
                return
            } else {
                SamportLogger.shared.log("WFD", "Daemon command failed (\(daemonResp ?? "nil")) -> aborting WFD start")
                return
            }
        }
        guard isRunning else { return }

        // Retry RTSP connect + initial M1 read briefly while Samsung libremotedisplay_wfd.so binds TCP :7236
        // (Over USB `adb forward`, connect() succeeds immediately even before the phone starts listening and yields EOF on recv.)
        var connectedRtspFD: Int32 = -1
        var rtspBuf = Data()
        var firstRtspMsg: (headers: String, cseq: Int, body: String)? = nil

        func recvRTSPMessageFrom(fd: Int32) -> (headers: String, cseq: Int, body: String)? {
            let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])
            var tmp = [UInt8](repeating: 0, count: 4096)
            while rtspBuf.range(of: delimiter) == nil {
                if !isRunning { return nil }
                let n = recv(fd, &tmp, tmp.count, 0)
                if n <= 0 { return nil }
                rtspBuf.append(tmp, count: n)
            }
            guard let range = rtspBuf.range(of: delimiter) else { return nil }
            let headerData = rtspBuf.subdata(in: 0..<range.lowerBound)
            rtspBuf.removeSubrange(0..<range.upperBound)
            let headers = String(data: headerData, encoding: .utf8) ?? ""

            var contentLen = 0
            var cseq = 1
            for line in headers.components(separatedBy: "\r\n") {
                let low = line.lowercased()
                if low.hasPrefix("content-length:") {
                    contentLen = Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)) ?? 0
                } else if low.hasPrefix("cseq:") {
                    cseq = Int(line.dropFirst("cseq:".count).trimmingCharacters(in: .whitespaces)) ?? 1
                }
            }
            while rtspBuf.count < contentLen {
                if !isRunning { return nil }
                let n = recv(fd, &tmp, tmp.count, 0)
                if n <= 0 { return nil }
                rtspBuf.append(tmp, count: n)
            }
            let bodyData = rtspBuf.subdata(in: 0..<contentLen)
            rtspBuf.removeSubrange(0..<contentLen)
            let body = String(data: bodyData, encoding: .utf8) ?? ""
            return (headers, cseq, body)
        }

        for attempt in 0..<8 {
            guard isRunning else { return }
            let candidateFD = connectTCPSocket(host: connectHost, port: 7236, timeoutSec: 4)
            if candidateFD < 0 {
                if attempt < 7 { Thread.sleep(forTimeInterval: 0.35) }
                continue
            }
            var m1Tv = timeval(tv_sec: 5, tv_usec: 0)
            setsockopt(candidateFD, SOL_SOCKET, SO_RCVTIMEO, &m1Tv, socklen_t(MemoryLayout<timeval>.size))
            rtspBuf.removeAll(keepingCapacity: true)
            if let m1 = recvRTSPMessageFrom(fd: candidateFD) {
                connectedRtspFD = candidateFD
                firstRtspMsg = m1
                break
            }
            close(candidateFD)
            if attempt < 7 { Thread.sleep(forTimeInterval: 0.35) }
        }
        stateLock.lock()
        if !_isRunning {
            stateLock.unlock()
            if connectedRtspFD >= 0 { close(connectedRtspFD) }
            return
        }
        rtspFD = connectedRtspFD
        stateLock.unlock()
        guard connectedRtspFD >= 0, let initialMsg = firstRtspMsg else {
            onLog("[Lỗi] Không thể kết nối RTSP tới \(connectHost):7236.")
            return
        }
        var kaTv = timeval(tv_sec: 8, tv_usec: 0)
        setsockopt(connectedRtspFD, SOL_SOCKET, SO_RCVTIMEO, &kaTv, socklen_t(MemoryLayout<timeval>.size))
        onLog("[+] Đã kết nối WFD RTSP tới \(connectHost):7236 (\(useWifiLAN ? "Wi-Fi LAN trực tiếp" : "Có dây USB-C Tunnel")).")
        if !notifyPhoneIP.isEmpty && notifyPhoneIP != "127.0.0.1" {
            sendPhoneUDP(notifyPhoneIP, "MAC_DEX_CONNECTED:\(wfdMode)")
        }

        var uibcPort: UInt16?
        var pendingInitialMsg: (headers: String, cseq: Int, body: String)? = initialMsg

        while isRunning {
            let msg: (headers: String, cseq: Int, body: String)
            if let first = pendingInitialMsg {
                pendingInitialMsg = nil
                msg = first
            } else if let next = recvRTSPMessageFrom(fd: connectedRtspFD) {
                msg = next
            } else {
                onLog("[*] Kết nối RTSP đã đóng.")
                return
            }
            let firstLine = msg.headers.components(separatedBy: "\r\n").first ?? ""
            if firstLine.hasPrefix("OPTIONS") {
                let m1Reply = "RTSP/1.0 200 OK\r\nCSeq: \(msg.cseq)\r\nPublic: org.wfa.wfd1.0, GET_PARAMETER, SET_PARAMETER\r\n\r\n"
                _ = sendAll(fd: rtspFD, bytes: Array(m1Reply.utf8))
                let m2Req = "OPTIONS * RTSP/1.0\r\nCSeq: \(myCSeq)\r\nRequire: org.wfa.wfd1.0\r\n\r\n"
                myCSeq += 1
                _ = sendAll(fd: rtspFD, bytes: Array(m2Req.utf8))
            } else if firstLine.hasPrefix("GET_PARAMETER") {
                if msg.body.contains("wfd_video_formats") {
                    // Advertise LPCM 00000002 00 (48kHz 16-bit Stereo LPCM) + full 1080p60/QHD60 H.264 Level 5.1 mask (3f)
                    let m3Body =
                        "wfd_video_formats: 38 00 03 3f 003fffff ffffffff 0003ffff 00 0000 0000 00 none none\r\n" +
                        "wfd_audio_codecs: LPCM 00000002 00\r\n" +
                        "wfd_client_rtp_ports: RTP/AVP/TCP;unicast 19000 0 mode=play\r\n" +
                        "wfd_content_protection: none\r\n" +
                        "wfd_uibc_capability: input_category_list=GENERIC, HIDC;generic_cap_list=Keyboard, Mouse, SingleTouch, MultiTouch, Gesture;hidc_cap_list=Keyboard/USB, Mouse/USB, SingleTouch/USB, MultiTouch/USB;port=none\r\n" +
                        "wfd_sec_screensharing: yes\r\n" +
                        "wfd_sec_portrait_display: disable\r\n" +
                        "wfd_sec_rotation: none\r\n" +
                        "wfd_sec_hw_rotation: none\r\n" +
                        "wfd_sec_framerate: \(fps)\r\n"
                    let m3Reply = "RTSP/1.0 200 OK\r\nCSeq: \(msg.cseq)\r\nContent-Type: text/parameters\r\nContent-Length: \(m3Body.utf8.count)\r\n\r\n\(m3Body)"
                    _ = sendAll(fd: rtspFD, bytes: Array(m3Reply.utf8))
                } else {
                    let ok = "RTSP/1.0 200 OK\r\nCSeq: \(msg.cseq)\r\n\r\n"
                    _ = sendAll(fd: rtspFD, bytes: Array(ok.utf8))
                }
            } else if firstLine.hasPrefix("SET_PARAMETER") {
                if let range = msg.body.range(of: #"port=(\d+)"#, options: .regularExpression) {
                    let sub = String(msg.body[range]).replacingOccurrences(of: "port=", with: "")
                    if let p = UInt16(sub) {
                        uibcPort = p
                    }
                }
                let ok = "RTSP/1.0 200 OK\r\nCSeq: \(msg.cseq)\r\n\r\n"
                _ = sendAll(fd: rtspFD, bytes: Array(ok.utf8))

                if msg.body.contains("wfd_trigger_method: SETUP") {
                    let setupReq = "SETUP rtsp://\(listenIP)/wfd1.0/streamid=0 RTSP/1.0\r\nCSeq: \(myCSeq)\r\nTransport: RTP/AVP/TCP;unicast;client_port=19000\r\n\r\n"
                    myCSeq += 1
                    _ = sendAll(fd: rtspFD, bytes: Array(setupReq.utf8))

                    var clientAddr = sockaddr_in()
                    var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                    let acceptedFD = withUnsafeMutablePointer(to: &clientAddr) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            accept(srvFD, $0, &addrLen)
                        }
                    }
                    stateLock.lock()
                    if !_isRunning {
                        stateLock.unlock()
                        if acceptedFD >= 0 { close(acceptedFD) }
                        return
                    }
                    rtpConnFD = acceptedFD
                    stateLock.unlock()
                    guard acceptedFD >= 0 else {
                        onLog("[Lỗi] Điện thoại không kết nối RTP-over-TCP tới cổng 19000 (kiểm tra Firewall macOS).")
                        return
                    }
                    var tv = timeval(tv_sec: 2, tv_usec: 0)
                    setsockopt(acceptedFD, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                    var rcvBuf: Int32 = 4 * 1024 * 1024
                    setsockopt(acceptedFD, SOL_SOCKET, SO_RCVBUF, &rcvBuf, socklen_t(MemoryLayout<Int32>.size))
                    var noDelay: Int32 = 1
                    setsockopt(acceptedFD, IPPROTO_TCP, TCP_NODELAY, &noDelay, socklen_t(MemoryLayout<Int32>.size))
                    onLog("[+] Đã nhận kết nối RTP-over-TCP (cổng 19000) (Video H.264 + Audio LPCM 48kHz)!")
                }
            } else if firstLine.hasPrefix("RTSP/1.0 200 OK") {
                if msg.headers.contains("Transport:") && sessionID == nil {
                    for line in msg.headers.components(separatedBy: "\r\n") {
                        if line.lowercased().hasPrefix("session:") {
                            let val = line.dropFirst("session:".count).trimmingCharacters(in: .whitespaces)
                            sessionID = val.components(separatedBy: ";").first?.trimmingCharacters(in: .whitespaces)
                        }
                    }
                    if let p = uibcPort {
                        if !useWifiLAN {
                            _ = runADBCommand(["forward", "tcp:\(p)", "tcp:\(p)"])
                        }
                        if uibc.connect(host: connectHost, port: p) {
                            onLog("[+] Đã kết nối kênh điều khiển chuột/phím UIBC (cổng \(p))!")
                        }
                    }
                    daemonInput.connect(host: connectHost, port: 7240)
                    let sid = sessionID ?? "0"
                    let playReq = "PLAY rtsp://\(listenIP)/wfd1.0/streamid=0 RTSP/1.0\r\nCSeq: \(myCSeq)\r\nSession: \(sid)\r\n\r\n"
                    myCSeq += 1
                    _ = sendAll(fd: rtspFD, bytes: Array(playReq.utf8))
                } else if sessionID != nil && msg.cseq >= 3 {
                    onLog("[+] Bắt đầu phát Video 1080p60 (VideoToolbox) + Âm thanh Stereo 48kHz (CoreAudio) qua Mac!")
                    break
                }
            }
        }

        // Launch dedicated RTSP Keep-Alive thread so 30s session timeout never drops
        startRTSPKeepAliveLoop(initialBuffer: rtspBuf)

        let streamStart = ProcessInfo.processInfo.systemUptime
        var lastStatsTime = streamStart
        var lastBytes = 0
        var lastFrames = 0
        var sentAutoUnlock = false

        while isRunning {
            let connFD = currentRtpConnFD()
            guard connFD >= 0 else { break }
            let cont = autoreleasepool { () -> Bool in
                guard let lenBytes = recvExact(fd: connFD, count: 2, retryOnTimeout: true, isRunning: { [weak self] in self?.isRunning ?? false }) else {
                    return false
                }
                let pktLen = (Int(lenBytes[0]) << 8) | Int(lenBytes[1])
                guard pktLen > 12,
                      let pkt = recvExact(fd: connFD, count: pktLen, retryOnTimeout: true, isRunning: { [weak self] in self?.isRunning ?? false }) else {
                    return false
                }
                demuxer.feedRTPPayload(pkt[12..<pkt.count])

                let now = ProcessInfo.processInfo.systemUptime
                if !sentAutoUnlock && (now - streamStart) >= 1.1 {
                    sentAutoUnlock = true
                    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                        _ = self?.sendDaemonCommand("ENSURE_WFD_AUDIO")
                    }
                    if wfdMode == 2 {
                        onLog("[*] Tự động gửi gói UIBC Touch (960, 540) để mở khóa màn hình chờ Wireless DeX...")
                        sendUnlockTap()
                    }
                }

                if now - lastStatsTime >= 1.0 {
                    let dt = now - lastStatsTime
                    let dBytes = demuxer.totalBytes - lastBytes
                    let dFrames = demuxer.decodedFrames - lastFrames
                    let mbps = (Double(dBytes) * 8.0) / (dt * 1_000_000.0)
                    let curFps = Int(round(Double(dFrames) / dt))
                    lastStatsTime = now
                    lastBytes = demuxer.totalBytes
                    lastFrames = demuxer.decodedFrames
                    let audioState = demuxer.audioPlayer.isMuted ? "Tắt tiếng" : "48kHz Mac"
                    onStatusUpdate(String(format: "DeX %d×%d • %d FPS • %.1f Mbps • %@ • %@", demuxer.streamWidth, demuxer.streamHeight, curFps, mbps, audioState, useWifiLAN ? "Wi-Fi LAN" : "USB WFD"))
                }
                return true
            }
            if !cont { break }
        }
    }
}

// MARK: - iPhone-Mirroring-Style Floating Pop-Up Hover Titlebar (Above Phone Bezel — Never Covers Android Status Bar)

final class PhoneMirrorHoverHeaderView: NSView {
    private let effectView = NSVisualEffectView()

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.cornerRadius = 14.0
        layer?.masksToBounds = true
        layer?.borderWidth = 0.8
        layer?.borderColor = NSColor.white.withAlphaComponent(0.22).cgColor

        effectView.material = .hudWindow
        effectView.blendingMode = .behindWindow
        effectView.state = .active
        effectView.autoresizingMask = [.width, .height]
        effectView.frame = bounds
        addSubview(effectView)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func layout() {
        super.layout()
        effectView.frame = bounds
    }

    override func mouseDown(with event: NSEvent) {
        window?.performDrag(with: event)
    }
}

final class PhoneMirrorHoverRootView: NSView {
    static let topSlotHeight: CGFloat = 34.0

    let hoverHeaderView = PhoneMirrorHoverHeaderView()
    let phoneFrameContainer = NSView()
    private var trackingArea: NSTrackingArea?
    private var isChromeVisible = false
    private var hoverWatchTimer: Timer?
    private var animationToken: Int = 0
    private let headerHeight: CGFloat = 28.0

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.backgroundColor = NSColor.clear.cgColor
        layer?.masksToBounds = false

        // 1. Floating frosted-glass titlebar pill tucked BEHIND the top of the phone frame until hovered
        hoverHeaderView.alphaValue = 0.0
        hoverHeaderView.isHidden = true
        addSubview(hoverHeaderView)

        // 2. Rounded Galaxy Z Fold8 hardware frame strictly below the 34pt top hood (0% overlap with Android status bar!)
        phoneFrameContainer.wantsLayer = true
        phoneFrameContainer.layer?.cornerRadius = 22.0
        phoneFrameContainer.layer?.masksToBounds = true
        phoneFrameContainer.layer?.backgroundColor = NSColor.black.cgColor
        phoneFrameContainer.layer?.borderWidth = 1.0
        phoneFrameContainer.layer?.borderColor = NSColor(calibratedWhite: 0.36, alpha: 0.55).cgColor
        addSubview(phoneFrameContainer)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    deinit {
        hoverWatchTimer?.invalidate()
        hoverWatchTimer = nil
    }

    func attachPhoneView(_ phoneView: NSView) {
        layoutSubframes()
        phoneView.frame = phoneFrameContainer.bounds
        phoneView.autoresizingMask = [.width, .height]
        phoneFrameContainer.addSubview(phoneView)
    }

    private func layoutSubframes() {
        let topSlot = PhoneMirrorHoverRootView.topSlotHeight
        let phoneH = max(100.0, bounds.height - topSlot)
        phoneFrameContainer.frame = NSRect(x: 0, y: 0, width: bounds.width, height: phoneH)
        // Aligned directly with macOS's native 28pt traffic-light band at the top of the window, 4pt above the phone bezel
        hoverHeaderView.frame = NSRect(x: 2, y: bounds.height - headerHeight - 2.0, width: max(120, bounds.width - 4), height: headerHeight)
    }

    override func layout() {
        super.layout()
        layoutSubframes()
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let existing = trackingArea {
            removeTrackingArea(existing)
        }
        let area = NSTrackingArea(
            rect: bounds,
            options: [.mouseEnteredAndExited, .mouseMoved, .activeAlways, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        trackingArea = area
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window != nil {
            setTrafficLightsVisible(false, animated: false)
        } else {
            hoverWatchTimer?.invalidate()
            hoverWatchTimer = nil
        }
    }

    private func trafficLightButtons() -> [NSButton] {
        guard let win = window else { return [] }
        return [
            win.standardWindowButton(.closeButton),
            win.standardWindowButton(.miniaturizeButton),
            win.standardWindowButton(.zoomButton)
        ].compactMap { $0 }
    }

    private func isMouseInHoverZone() -> Bool {
        guard let win = window, win.isVisible else { return false }
        let ptInScreen = NSEvent.mouseLocation
        let frame = win.frame
        guard frame.contains(ptInScreen) else { return false }
        let distFromTop = frame.maxY - ptInScreen.y
        // Trigger when hovering the 34pt space above the phone OR the top 14pt rim of the phone bezel
        let triggerDepth: CGFloat = isChromeVisible ? 52.0 : 48.0
        return distFromTop >= -2.0 && distFromTop <= triggerDepth
    }

    private func animateLayerSlide(layer: CALayer?, fromY: CGFloat, toY: CGFloat, show: Bool) {
        guard let layer = layer else { return }
        layer.removeAnimation(forKey: "samportHoverSlide")
        let fromTransform = CATransform3DMakeTranslation(0, fromY, 0)
        let toTransform = CATransform3DMakeTranslation(0, toY, 0)
        layer.transform = toTransform

        if show {
            let spring = CASpringAnimation(keyPath: "transform")
            spring.fromValue = NSValue(caTransform3D: fromTransform)
            spring.toValue = NSValue(caTransform3D: toTransform)
            spring.mass = 1.0
            spring.stiffness = 340.0
            spring.damping = 25.0
            spring.initialVelocity = 1.8
            spring.duration = spring.settlingDuration
            layer.add(spring, forKey: "samportHoverSlide")
        } else {
            let anim = CABasicAnimation(keyPath: "transform")
            anim.fromValue = NSValue(caTransform3D: fromTransform)
            anim.toValue = NSValue(caTransform3D: toTransform)
            anim.duration = 0.20
            anim.timingFunction = CAMediaTimingFunction(controlPoints: 0.4, 0.0, 0.2, 1.0)
            layer.add(anim, forKey: "samportHoverSlide")
        }
    }

    func setTrafficLightsVisible(_ visible: Bool, animated: Bool) {
        if isChromeVisible == visible && animated { return }
        isChromeVisible = visible
        animationToken += 1
        let token = animationToken
        let buttons = trafficLightButtons()

        if visible {
            hoverHeaderView.isHidden = false
            for btn in buttons {
                btn.wantsLayer = true
                btn.isHidden = false
            }
            window?.invalidateShadow()
            if hoverWatchTimer == nil {
                hoverWatchTimer = Timer.scheduledTimer(withTimeInterval: 0.14, repeats: true) { [weak self] _ in
                    guard let self = self else { return }
                    if !self.isMouseInHoverZone() {
                        self.setTrafficLightsVisible(false, animated: true)
                    }
                }
            }
        } else {
            hoverWatchTimer?.invalidate()
            hoverWatchTimer = nil
        }

        // Pop UPWARD out of the top phone bezel (-20 -> 0) on show, tuck back DOWN (0 -> -20) behind the phone bezel on hide
        let headerTuckedY: CGFloat = -20.0

        if animated {
            animateLayerSlide(
                layer: hoverHeaderView.layer,
                fromY: visible ? headerTuckedY : 0.0,
                toY: visible ? 0.0 : headerTuckedY,
                show: visible
            )
            for btn in buttons {
                // Button slides upward to emerge into the header pill when showing
                let sign: CGFloat = (btn.superview?.isFlipped ?? false) ? 1.0 : -1.0
                let tuckedOffset = sign * 16.0
                animateLayerSlide(
                    layer: btn.layer,
                    fromY: visible ? tuckedOffset : 0.0,
                    toY: visible ? 0.0 : tuckedOffset,
                    show: visible
                )
            }

            NSAnimationContext.runAnimationGroup({ ctx in
                ctx.duration = visible ? 0.22 : 0.18
                ctx.timingFunction = CAMediaTimingFunction(controlPoints: 0.22, 1.0, 0.36, 1.0)
                self.hoverHeaderView.animator().alphaValue = visible ? 1.0 : 0.0
                for btn in buttons {
                    btn.animator().alphaValue = visible ? 1.0 : 0.0
                }
            }, completionHandler: { [weak self] in
                guard let self = self, self.animationToken == token, !self.isChromeVisible else { return }
                self.hoverHeaderView.isHidden = true
                for btn in self.trafficLightButtons() {
                    btn.isHidden = true
                }
                self.window?.invalidateShadow()
            })
        } else {
            hoverHeaderView.layer?.removeAnimation(forKey: "samportHoverSlide")
            hoverHeaderView.layer?.transform = visible ? CATransform3DIdentity : CATransform3DMakeTranslation(0, headerTuckedY, 0)
            hoverHeaderView.alphaValue = visible ? 1.0 : 0.0
            hoverHeaderView.isHidden = !visible
            for btn in buttons {
                btn.wantsLayer = true
                let sign: CGFloat = (btn.superview?.isFlipped ?? false) ? 1.0 : -1.0
                btn.layer?.removeAnimation(forKey: "samportHoverSlide")
                btn.layer?.transform = visible ? CATransform3DIdentity : CATransform3DMakeTranslation(0, sign * 16.0, 0)
                btn.alphaValue = visible ? 1.0 : 0.0
                btn.isHidden = !visible
            }
            window?.invalidateShadow()
        }
    }

    override func mouseMoved(with event: NSEvent) {
        super.mouseMoved(with: event)
        let inZone = isMouseInHoverZone()
        if inZone != isChromeVisible {
            setTrafficLightsVisible(inZone, animated: true)
        }
    }

    override func mouseEntered(with event: NSEvent) {
        super.mouseEntered(with: event)
        if isMouseInHoverZone() {
            setTrafficLightsVisible(true, animated: true)
        }
    }

    override func mouseExited(with event: NSEvent) {
        super.mouseExited(with: event)
        if !isMouseInHoverZone() {
            setTrafficLightsVisible(false, animated: true)
        }
    }
}

// MARK: - Main Controller & Native DeX / Phone Mirror Window

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate, UNUserNotificationCenterDelegate {
    var window: NSWindow!
    var statusLabel: NSTextField!

    var logoImageView: NSImageView?
    var titleLabelField: NSTextField!

    var titlebarFoldPillView: NSView?
    var titlebarFoldCoverBgView: NSView?
    var titlebarFoldInnerBgView: NSView?
    var titlebarFoldCoverLabel: NSTextField?
    var titlebarFoldInnerLabel: NSTextField?

    var toggleButton: NSButton!
    var toggleBgView: NSView!
    var toggleTitleField: NSTextField!

    var dexWindow: NSWindow?
    var dexView: DeXInteractiveView?
    var wfdSession: WFDSinkSession?
    var selectedWfdMode: Int = 2 // Driven by phone's DeX / Mirror toggle (2 = DeX, 0 = Mirror)
    var phoneRemoteReady: Bool = false
    var phonePreferredMode: Int = 2
    var selectedFoldInnerScreen: Bool = false // false = Cover Screen (1248x1972), true = Inner Screen (2448x1848)
    var phoneLogicalSize = NSSize(width: 1248, height: 1972)
    var activeSerial: String?
    var activeWifiIP: String?
    var phoneApkReachable = false
    var phoneDaemonAlive = false
    var autoProvisionedSerial: String?
    var usbForwardedSerial: String?
    var lastUdpDiscoveryTime: TimeInterval = 0
    var lastContinuityPollTime: TimeInterval = 0
    var refreshTimer: Timer?
    var udpTriggerFD: Int32 = -1
    var lastTriggerTimestamp: TimeInterval = 0
    var isSwitchingTransport = false
    var userInitiatedStop = false
    var lastSyncedPhoneClipboard: String = ""

    // MARK: - Samport Continuity Suite State (Menu Bar, Notifications, Media, Calls, Hotspot, Handoff)
    var statusItem: NSStatusItem?
    var menuHeaderItem: NSMenuItem?
    var menuConnectItem: NSMenuItem?
    var menuNowPlayingItem: NSMenuItem?
    var menuHotspotItem: NSMenuItem?
    var menuDndItem: NSMenuItem?
    var menuProximityLockItem: NSMenuItem?

    var phoneBatteryPercent: Int = -1
    var phoneIsCharging: Bool = false
    var phoneDndActive: Bool = false
    var phoneHotspotActive: Bool = false
    var phoneCallState: Int = 0
    var lastPresentedCallState: Int = 0
    var phoneCallerNumber: String = ""
    var phoneMediaTitle: String = ""
    var phoneMediaArtist: String = ""
    var phoneDeviceName: String = "Samsung Galaxy"
    var phoneIsFoldable: Bool = false

    var proximityAutoLockEnabled: Bool = false
    var hasEverConnectedPhone: Bool = false
    var lastPhoneSeenTimestamp: TimeInterval = 0
    var didTriggerProximityLock: Bool = false
    var recentNotificationTimestamps = [String: TimeInterval]()
    var appIconPNGCache = [String: Data]()
    private let iconCacheLock = NSLock()
    private let stateSyncLock = NSLock()
    private var isPresentingCallAlert = false
    var lastHandoffUrl: String = ""
    var lastHandoffTimestamp: TimeInterval = 0
    var isConnecting: Bool = false
    var connectGeneration: Int = 0
    var connectProgressText: String = ""
    var lastConnectError: String = ""
    var lastConnectErrorUntil: TimeInterval = 0
    private let daemonRecoveryLock = NSLock()

    var languagePreference: String {
        get { UserDefaults.standard.string(forKey: "SamportLanguage") ?? "auto" }
        set { UserDefaults.standard.set(newValue, forKey: "SamportLanguage") }
    }

    var dexResolutionPreference: String {
        get { UserDefaults.standard.string(forKey: "SamportDeXResolution") ?? "auto" }
        set { UserDefaults.standard.set(newValue, forKey: "SamportDeXResolution") }
    }

    /// Resolves target DeX resolution:
    /// - "auto" (default): inspects physical pixel size of the active Mac display (`NSScreen.backingScaleFactor`).
    ///   On 4K / 5K / 6K & 16" Retina displays (>= 3400px wide or >= 2000px tall), automatically picks 1440p60 QHD
    ///   (exact 2x integer Retina scaling on 5K Studio Display while keeping silky 60 FPS).
    ///   On standard laptops / 1080p monitors, automatically picks 1080p60 for lowest latency & heat.
    func dexResolutionSpec() -> (width: Int, height: Int, fps: Int, shortLabel: String) {
        switch dexResolutionPreference {
        case "1080p": return (1920, 1080, 60, "1080p60")
        case "1440p": return (2560, 1440, 60, "1440p60")
        case "4k":    return (3840, 2160, 30, "4K30")
        default:
            let screen = dexWindow?.screen ?? window?.screen ?? NSScreen.main
            if let sc = screen {
                let scale = max(1.0, sc.backingScaleFactor)
                let pxW = Int(round(sc.frame.width * scale))
                let pxH = Int(round(sc.frame.height * scale))
                if pxW >= 3400 || pxH >= 2000 {
                    return (2560, 1440, 60, "1440p60")
                }
            }
            return (1920, 1080, 60, "1080p60")
        }
    }

    var isVietnameseLocale: Bool {
        let pref = languagePreference
        if pref == "vi" { return true }
        if pref == "en" { return false }
        let first = Locale.preferredLanguages.first?.lowercased() ?? ""
        return first.hasPrefix("vi")
    }

    func tr(_ vi: String, _ en: String) -> String {
        return isVietnameseLocale ? vi : en
    }

    func resourceFilePath(_ filename: String) -> String {
        let bundlePath = Bundle.main.bundlePath
        let sibling = (bundlePath as NSString).deletingLastPathComponent + "/" + filename
        if FileManager.default.fileExists(atPath: sibling) {
            return sibling
        }
        if let resDir = Bundle.main.resourcePath {
            let bundled = resDir + "/" + filename
            if FileManager.default.fileExists(atPath: bundled) {
                return bundled
            }
        }
        return filename
    }

    func controllerScriptPath() -> String {
        return resourceFilePath("fold8-dex.py")
    }

    func apkFilePath() -> String {
        let samport = resourceFilePath("Samport.apk")
        if FileManager.default.fileExists(atPath: samport) {
            return samport
        }
        return resourceFilePath("Fold8DeX.apk")
    }

    func appLogoImage() -> NSImage? {
        let icns = resourceFilePath("AppIcon.icns")
        if FileManager.default.fileExists(atPath: icns), let img = NSImage(contentsOfFile: icns) {
            return img
        }
        return nil
    }

    func daemonJarPath() -> String {
        return resourceFilePath("fold8-dex-daemon.jar")
    }

    func adbBinaryPath() -> String {
        if FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/adb") {
            return "/opt/homebrew/bin/adb"
        }
        return "/usr/local/bin/adb"
    }

    /// Fast (<15ms) check for whether the phone is physically plugged into the Mac via a USB-C cable.
    /// Returns the USB serial if a physical USB device is connected, or nil if wireless-only.
    func detectPhysicalUSBCableSerial() -> String? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: adbBinaryPath())
        proc.arguments = ["devices"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            let out = String(data: data, encoding: .utf8) ?? ""
            for line in out.components(separatedBy: "\n").dropFirst() {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty { continue }
                let parts = trimmed.components(separatedBy: .whitespaces).filter { !$0.isEmpty }
                let serial = parts[0]
                let isWirelessOrEmulator = serial.contains(":")
                    || serial.contains("._adb")
                    || serial.contains("._tcp")
                    || serial.hasPrefix("emulator-")
                if parts.count >= 2 && parts[1] == "device" && !isWirelessOrEmulator {
                    return serial
                }
            }
        } catch {}
        return nil
    }

    func runADB(_ args: [String], serial explicitSerial: String? = nil, ignoreDefaultSerial: Bool = false) -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: adbBinaryPath())
        var fullArgs = [String]()
        let targetSerial: String?
        if ignoreDefaultSerial {
            targetSerial = explicitSerial
        } else {
            stateSyncLock.lock()
            let fallback = activeSerial
            stateSyncLock.unlock()
            targetSerial = explicitSerial ?? fallback
        }
        if let s = targetSerial, !s.isEmpty {
            fullArgs.append(contentsOf: ["-s", s])
        }
        fullArgs.append(contentsOf: args)
        proc.arguments = fullArgs
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return String(data: data, encoding: .utf8) ?? ""
        } catch {
            return error.localizedDescription
        }
    }

    func getLocalBroadcastAddresses() -> [String] {
        var result = ["255.255.255.255"]
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let flags = Int32(cur.pointee.ifa_flags)
            if (flags & IFF_UP) != 0, (flags & IFF_BROADCAST) != 0, (flags & IFF_LOOPBACK) == 0,
               let dst = cur.pointee.ifa_dstaddr, dst.pointee.sa_family == sa_family_t(AF_INET) {
                var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(dst, socklen_t(dst.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let bcast = String(cString: hostBuf)
                    if !bcast.isEmpty && !result.contains(bcast) {
                        result.insert(bcast, at: 0)
                    }
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return result
    }

    func sendUDPRequestToPhoneAPK(phoneIP: String, message: String, timeoutMs: Int = 5500) -> String? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var tv = timeval(tv_sec: timeoutMs / 1000, tv_usec: Int32((timeoutMs % 1000) * 1000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(7238).bigEndian
        guard inet_pton(AF_INET, phoneIP, &addr.sin_addr) == 1 else { return nil }

        let signed = SamportCrypto.shared.signUdpText(message)
        let bytes = Array(signed.utf8)
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(fd, base, bytes.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        var buf = [UInt8](repeating: 0, count: 4096)
        var src = sockaddr_in()
        var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &src) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                recvfrom(fd, &buf, buf.count, 0, sa, &srcLen)
            }
        }
        guard n > 0 else { return nil }
        let rawReply = String(bytes: buf[0..<n], encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if rawReply.hasPrefix("SENC:") {
            return SamportCrypto.shared.decryptUdpMessage(rawReply, scope: "mac_req_enc")
        }
        return SamportCrypto.shared.verifyUdpText(rawReply, scope: "mac_req_auth")
    }

    func sendUDPToPhoneAPK(phoneIP: String, message: String) {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, socklen_t(MemoryLayout<Int32>.size))

        var targets = [String]()
        if !phoneIP.isEmpty && phoneIP != "127.0.0.1" && SamportCrypto.isValidIPv4(phoneIP) {
            targets.append(phoneIP)
        } else {
            targets = getLocalBroadcastAddresses()
        }

        let signed = SamportCrypto.shared.signUdpText(message)
        let bytes = Array(signed.utf8)
        for host in targets {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = UInt16(7238).bigEndian
            guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else { continue }
            bytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        _ = sendto(fd, base, bytes.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
        }
    }

    func probePhoneAPKOverUDP() -> (ip: String, hasPerm: Bool, daemonAlive: Bool, ready: Bool, mode: Int)? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, socklen_t(MemoryLayout<Int32>.size))
        // 900ms comfortably outlasts Android's 150ms local daemon liveness check even after phone reboot
        var tv = timeval(tv_sec: 0, tv_usec: 900_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var targets = getLocalBroadcastAddresses()
        stateSyncLock.lock()
        let cachedIP = activeWifiIP
        stateSyncLock.unlock()
        if let ip = cachedIP, !ip.isEmpty, !targets.contains(ip) {
            targets.insert(ip, at: 0)
        }
        let signedDiscover = SamportCrypto.shared.signUdpText("MAC_DISCOVER")
        let msg = Array(signedDiscover.utf8)
        for host in targets {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = UInt16(7238).bigEndian
            guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else { continue }
            msg.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        _ = sendto(fd, base, msg.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
        }

        var buf = [UInt8](repeating: 0, count: 2048)
        var srcAddr = sockaddr_in()
        var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &srcAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                recvfrom(fd, &buf, buf.count, 0, sa, &srcLen)
            }
        }
        guard n > 0 else { return nil }
        let rawReply = String(bytes: buf[0..<n], encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard let reply = SamportCrypto.shared.verifyUdpText(rawReply, scope: "mac_discover_reply"),
              reply.hasPrefix("FOLD8_APK_HERE:") else { return nil }
        let parts = reply.components(separatedBy: ":")
        guard parts.count >= 4 else { return nil }
        let ip = parts[1]
        guard SamportCrypto.isValidIPv4(ip) else { return nil }
        let hasPerm = (parts[2] == "1")
        let daemonAlive = (parts[3] == "1")
        let ready = (parts.count >= 6) ? (parts[5] == "1") : false
        let mode = (parts.count >= 7) ? ((parts[6] == "0") ? 0 : 2) : 2
        return (ip, hasPerm, daemonAlive, ready, mode)
    }

    func startMacUdpTriggerListener() {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(7237).bigEndian
        addr.sin_addr.s_addr = INADDR_ANY.bigEndian

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            close(fd)
            return
        }
        self.udpTriggerFD = fd

        let t = Thread { [weak self] in
            // 16 KB buffer prevents truncating long Vietnamese notifications & long handoff URLs
            var buf = [UInt8](repeating: 0, count: 16384)
            while let self = self, self.udpTriggerFD >= 0 {
                autoreleasepool {
                    var src = sockaddr_in()
                    var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                    let n = withUnsafeMutablePointer(to: &src) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            recvfrom(self.udpTriggerFD, &buf, buf.count, 0, sa, &srcLen)
                        }
                    }
                    if n > 0 {
                        let rawMsg = String(bytes: buf[0..<n], encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        // ONLY accept AES-256-GCM encrypted & replay-checked SENC: messages from our paired phone!
                        guard let msg = SamportCrypto.shared.decryptUdpMessage(rawMsg, scope: "mac_udp7237") else {
                            return
                        }
                        self.handleIncomingPhoneUDP(msg)
                    }
                }
            }
        }
        t.name = "Fold8MacUDPTriggerListener"
        t.qualityOfService = .userInteractive
        t.start()
    }

    private func handleIncomingPhoneUDP(_ msg: String) {
        let now = ProcessInfo.processInfo.systemUptime
        if msg.hasPrefix("FOLD8_WFD_USB_READY:") || msg.hasPrefix("FOLD8_WFD_READY:") {
            let parts = msg.components(separatedBy: ":")
            if parts.count >= 2 && SamportCrypto.isValidIPv4(parts[1]) {
                let ip = parts[1]
                DispatchQueue.main.async { [weak self] in
                    self?.setActiveWifiIP(ip)
                    self?.pollContinuityState()
                }
            }
            SamportLogger.shared.log("UDP", "Ignored unsolicited remote trigger from phone (passive model): \(msg)")
        } else if msg.hasPrefix("FOLD8_NEED_BOOTSTRAP:") || msg.hasPrefix("FOLD8_NEED_DAEMON_BOOTSTRAP:") {
            guard now - lastTriggerTimestamp > 2.5 else { return }
            lastTriggerTimestamp = now
            let parts = msg.components(separatedBy: ":")
            guard parts.count >= 3, SamportCrypto.isValidIPv4(parts[1]) else { return }
            let ip = parts[1]
            let port = Int(parts[2]) ?? 0
            var busy = false
            DispatchQueue.main.sync {
                busy = (self.wfdSession != nil || self.isConnecting)
            }
            if busy {
                SamportLogger.shared.log("BOOTSTRAP", "Ignored UDP bootstrap (\(ip):\(port)) while session/Connect is active")
                return
            }
            SamportLogger.shared.log("BOOTSTRAP", "Paired phone requested passive wireless daemon bootstrap (\(ip):\(port))")
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                _ = self?.bootstrapAfterRebootAndStartDeX(phoneIP: ip, tlsPort: port)
            }
        } else if msg.hasPrefix("FOLD8_STOP_DEX:") || msg.hasPrefix("FOLD8_WFD_STOPPED") {
            guard now - lastTriggerTimestamp > 0.6 else { return }
            lastTriggerTimestamp = now
            SamportLogger.shared.log("SESSION", "Received remote stop signal from paired phone: \(msg)")
            DispatchQueue.main.async { [weak self] in
                guard let self = self else { return }
                self.userInitiatedStop = true
                let s = self.wfdSession
                self.wfdSession = nil
                s?.suppressDisconnectCleanup = true
                s?.stop()
                self.closeDeXWindowSafely()
                self.updateToggleUI()
                self.showControlWindowAfterRemoteEnded()
            }
        } else if msg.hasPrefix("FOLD8_NOTIF:") {
            let payload = String(msg.dropFirst("FOLD8_NOTIF:".count))
            DispatchQueue.main.async { [weak self] in
                self?.processIncomingPhoneNotification(payload: payload)
            }
        } else if msg.hasPrefix("FOLD8_HANDOFF_URL:") {
            let b64 = String(msg.dropFirst("FOLD8_HANDOFF_URL:".count))
            DispatchQueue.main.async { [weak self] in
                self?.processIncomingHandoffUrl(b64Url: b64)
            }
        }
    }

    private func setActiveWifiIP(_ ip: String?) {
        stateSyncLock.lock()
        activeWifiIP = ip
        stateSyncLock.unlock()
    }

    private func getActiveWifiIP() -> String? {
        stateSyncLock.lock()
        defer { stateSyncLock.unlock() }
        return activeWifiIP
    }

    private func setActiveSerial(_ serial: String?) {
        stateSyncLock.lock()
        activeSerial = serial
        stateSyncLock.unlock()
    }

    private func getActiveSerial() -> String? {
        stateSyncLock.lock()
        defer { stateSyncLock.unlock() }
        return activeSerial
    }

    @discardableResult
    private func bootstrapAfterRebootAndStartDeX(phoneIP: String, tlsPort: Int) -> Bool {
        guard SamportCrypto.isValidIPv4(phoneIP) else { return false }
        daemonRecoveryLock.lock()
        defer { daemonRecoveryLock.unlock() }

        if let pong = sendDaemonCommandToHost(host: phoneIP, cmd: "PING"), pong.hasPrefix("PONG") {
            SamportLogger.shared.log("BOOTSTRAP", "Daemon already healthy at \(phoneIP):7240 -> skipping restart")
            _ = sendUDPRequestToPhoneAPK(phoneIP: phoneIP, message: "MAC_SYNC_CONFIG", timeoutMs: 1500)
            DispatchQueue.main.async { [weak self] in
                self?.setActiveWifiIP(phoneIP)
                self?.phoneDaemonAlive = true
                self?.updateToggleUI()
            }
            return true
        }

        var targetPort = tlsPort
        if targetPort <= 0 {
            targetPort = discoverBonjourAdbTlsPort(forIP: phoneIP)
        }
        var daemonBootstrapped = false
        if targetPort > 0 && targetPort <= 65535 {
            let target = "\(phoneIP):\(targetPort)"
            // Use explicit serial parameter instead of mutating global activeSerial (eliminates race with USB threads!)
            var connOut = runADB(["connect", target], serial: nil, ignoreDefaultSerial: true)
            if !connOut.lowercased().contains("connected to") {
                _ = runADB(["kill-server"], serial: nil, ignoreDefaultSerial: true)
                Thread.sleep(forTimeInterval: 0.35)
                connOut = runADB(["connect", target], serial: nil, ignoreDefaultSerial: true)
            }
            if connOut.lowercased().contains("connected to") {
                provisionPairKeyToDevice(serial: target)
                ensurePhoneDaemonRunningLocked(forceReplaceBinary: false, serial: target)
                _ = runADB(["shell", "settings", "put", "global", "adb_wifi_enabled", "0"], serial: target, ignoreDefaultSerial: true)
                _ = runADB(["disconnect", target], serial: nil, ignoreDefaultSerial: true)
                daemonBootstrapped = true
            }
        }
        if !daemonBootstrapped {
            if let pong = sendDaemonCommandToHost(host: phoneIP, cmd: "PING"), pong.hasPrefix("PONG") {
                daemonBootstrapped = true
            }
        }
        if daemonBootstrapped {
            _ = sendUDPRequestToPhoneAPK(phoneIP: phoneIP, message: "MAC_SYNC_CONFIG", timeoutMs: 1800)
        }
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            self.setActiveWifiIP(phoneIP)
            self.phoneDaemonAlive = daemonBootstrapped
            SamportLogger.shared.log("BOOTSTRAP", "Passive daemon bootstrap finished (ok=\(daemonBootstrapped))")
            self.pollContinuityState()
            self.updateToggleUI()
        }
        return daemonBootstrapped
    }

    private func recoverPhoneDaemonIfNeeded(useWifi: Bool, usbSerial: String?, wifiIP: String) -> Bool {
        if !useWifi, let serial = usbSerial, !serial.isEmpty {
            daemonRecoveryLock.lock()
            defer { daemonRecoveryLock.unlock() }
            _ = runADB(["forward", "tcp:7240", "tcp:7240"], serial: serial, ignoreDefaultSerial: true)
            if let pong = sendDaemonCommandToHost(host: "127.0.0.1", cmd: "PING"), pong.hasPrefix("PONG") {
                stateSyncLock.lock(); usbForwardedSerial = serial; stateSyncLock.unlock()
                return true
            }
            SamportLogger.shared.log("RECOVERY", "Daemon unreachable over USB (\(serial)) -> starting single-instance daemon")
            setActiveSerial(serial)
            provisionPairKeyToDevice(serial: serial)
            ensurePhoneDaemonRunningLocked(forceReplaceBinary: false, serial: serial)
            _ = runADB(["forward", "tcp:7240", "tcp:7240"], serial: serial, ignoreDefaultSerial: true)
            stateSyncLock.lock(); usbForwardedSerial = serial; stateSyncLock.unlock()
            if !wifiIP.isEmpty {
                _ = sendUDPRequestToPhoneAPK(phoneIP: wifiIP, message: "MAC_SYNC_CONFIG", timeoutMs: 1500)
            }
            for _ in 0..<8 {
                if let pong = sendDaemonCommandToHost(host: "127.0.0.1", cmd: "PING"), pong.hasPrefix("PONG") {
                    SamportLogger.shared.log("RECOVERY", "USB daemon recovery succeeded (PONG received)")
                    return true
                }
                Thread.sleep(forTimeInterval: 0.25)
            }
            return false
        }

        if useWifi && !wifiIP.isEmpty {
            SamportLogger.shared.log("RECOVERY", "Daemon unreachable over Wi-Fi (\(wifiIP)) -> requesting passive wireless bootstrap")
            if let bootResp = sendUDPRequestToPhoneAPK(phoneIP: wifiIP, message: "MAC_REQUEST_BOOTSTRAP", timeoutMs: 6000) {
                SamportLogger.shared.log("RECOVERY", "Phone bootstrap response: \(bootResp)")
                if bootResp.hasPrefix("OK:DAEMON_ALREADY_ALIVE") {
                    return true
                }
                if bootResp.hasPrefix("OK:BOOTSTRAP:") {
                    let parts = bootResp.components(separatedBy: ":")
                    let bIP = (parts.count >= 3 && SamportCrypto.isValidIPv4(parts[2])) ? parts[2] : wifiIP
                    let bPort = (parts.count >= 4) ? (Int(parts[3]) ?? 0) : 0
                    if bootstrapAfterRebootAndStartDeX(phoneIP: bIP, tlsPort: bPort) {
                        for _ in 0..<6 {
                            if let pong = sendDaemonCommandToHost(host: bIP, cmd: "PING"), pong.hasPrefix("PONG") {
                                return true
                            }
                            Thread.sleep(forTimeInterval: 0.25)
                        }
                    }
                }
            }
        }
        return false
    }

    private func discoverBonjourAdbTlsPort(forIP phoneIP: String) -> Int {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/sh")
        proc.arguments = ["-c", " (dns-sd -Z _adb-tls-connect._tcp local. 2>/dev/null & pid=$!; sleep 1.2; kill $pid 2>/dev/null) "]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            for line in out.components(separatedBy: "\n") {
                let tokens = line.components(separatedBy: .whitespaces).filter { !$0.isEmpty }
                if let srvIdx = tokens.firstIndex(of: "SRV"), srvIdx + 4 < tokens.count {
                    // Zone format: <name> SRV <priority> <weight> <port> <target>
                    if let port = Int(tokens[srvIdx + 3]), port > 1024 && port <= 65535 {
                        let targetHost = tokens[srvIdx + 4]
                        if !phoneIP.isEmpty && (targetHost.contains(phoneIP) || line.contains(phoneIP)) {
                            return port
                        }
                    }
                }
            }
            return 0
        } catch {}
        return 0
    }

    private func localFileSHA256(_ path: String) -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/shasum")
        proc.arguments = ["-a", "256", path]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
            let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            return out.components(separatedBy: .whitespaces).first?.lowercased() ?? ""
        } catch {
            return ""
        }
    }

    /// Provisions the 256-bit shared pairing key over USB ADB to both Fold8DeXDaemon (/data/local/tmp/samport_pair.key)
    /// and Samport.apk's Android 11+ Scoped Storage staging path (/sdcard/Android/data/com.fold8.dex/files/.pair_key.tmp).
    private func provisionPairKeyToDevice(serial: String? = nil, forceStageApk: Bool = false) {
        let keyHex = SamportCrypto.shared.keyHex()
        guard keyHex.count == 64 else { return }
        // Multi-PC aware key merge (up to 8 paired computers) + avoid rewriting .pair_key.tmp if already present
        let stageClause = forceStageApk
            ? "mkdir -p /sdcard/Android/data/com.fold8.dex/files && cp \"$F\" /sdcard/Android/data/com.fold8.dex/files/.pair_key.tmp"
            : "if [ \"$ADDED\" = \"1\" ]; then mkdir -p /sdcard/Android/data/com.fold8.dex/files && cp \"$F\" /sdcard/Android/data/com.fold8.dex/files/.pair_key.tmp; fi"
        let cmd = "umask 077; K='\(keyHex)'; F=/data/local/tmp/samport_pair.key; ADDED=0; if ! grep -qx \"$K\" \"$F\" 2>/dev/null; then (printf '%s\\n' \"$K\"; grep -vx \"$K\" \"$F\" 2>/dev/null | head -n 7) > \"$F.tmp\" && mv \"$F.tmp\" \"$F\" && chmod 600 \"$F\"; ADDED=1; fi; \(stageClause)"
        _ = runADB(["shell", cmd], serial: serial, ignoreDefaultSerial: (serial != nil))
    }

    private func ensurePhoneDaemonRunningLocked(forceReplaceBinary: Bool, serial: String? = nil) {
        let jar = daemonJarPath()
        guard FileManager.default.fileExists(atPath: jar) else { return }

        let psOut = runADB(["shell", "ps -ef 2>/dev/null | grep '[F]old8DeXDaemon' || true"], serial: serial, ignoreDefaultSerial: (serial != nil)).trimmingCharacters(in: .whitespacesAndNewlines)
        let isRunningOnPhone = !psOut.isEmpty
        let localSha = localFileSHA256(jar)
        let remoteSha = runADB(["shell", "sha256sum /data/local/tmp/fold8-dex-daemon.jar 2>/dev/null | awk '{print $1}'"], serial: serial, ignoreDefaultSerial: (serial != nil)).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let jarMatches = !localSha.isEmpty && (localSha == remoteSha)

        if isRunningOnPhone && (!forceReplaceBinary || jarMatches) {
            SamportLogger.shared.log("DAEMON", "Fold8DeXDaemon already running with matching/valid binary -> skipping pkill/restart")
            return
        }

        if !jarMatches {
            _ = runADB(["push", jar, "/data/local/tmp/fold8-dex-daemon.jar"], serial: serial, ignoreDefaultSerial: (serial != nil))
        }
        if isRunningOnPhone {
            SamportLogger.shared.log("DAEMON", "Replacing outdated Fold8DeXDaemon binary (remote=\(remoteSha.prefix(8)), local=\(localSha.prefix(8)))")
            _ = runADB(["shell", "pkill -f '^app_process.*Fold8DeXDaemon' >/dev/null 2>&1 || true"], serial: serial, ignoreDefaultSerial: (serial != nil))
            Thread.sleep(forTimeInterval: 0.3)
        }
        let startCmd = "nohup setsid app_process -Djava.class.path=/data/local/tmp/fold8-dex-daemon.jar /data/local/tmp com.fold8.dex.Fold8DeXDaemon >/dev/null 2>&1 < /dev/null &"
        _ = runADB(["shell", startCmd], serial: serial, ignoreDefaultSerial: (serial != nil))
        Thread.sleep(forTimeInterval: 0.45)
    }

    func ensurePhoneDaemonRunning() {
        daemonRecoveryLock.lock()
        defer { daemonRecoveryLock.unlock() }
        ensurePhoneDaemonRunningLocked(forceReplaceBinary: false)
    }

    func provisionPhoneAppAndDaemon(launchOnPhone: Bool) {
        daemonRecoveryLock.lock()
        defer { daemonRecoveryLock.unlock() }
        var sessionActive = false
        DispatchQueue.main.sync { sessionActive = (self.wfdSession != nil) }
        if sessionActive {
            SamportLogger.shared.log("PROVISION", "Skipped background USB provisioning while WFD session is active")
            return
        }
        let serial = getActiveSerial()
        let apk = apkFilePath()
        var installedApk = false
        if FileManager.default.fileExists(atPath: apk) {
            _ = runADB(["install", "-r", apk], serial: serial, ignoreDefaultSerial: (serial != nil))
            installedApk = true
        }
        _ = runADB(["shell", "pm", "grant", "com.fold8.dex", "android.permission.WRITE_SECURE_SETTINGS"], serial: serial, ignoreDefaultSerial: (serial != nil))
        _ = runADB(["shell", "pm", "grant", "com.fold8.dex", "android.permission.POST_NOTIFICATIONS"], serial: serial, ignoreDefaultSerial: (serial != nil))
        _ = runADB(["shell", "dumpsys", "deviceidle", "whitelist", "+com.fold8.dex"], serial: serial, ignoreDefaultSerial: (serial != nil))
        _ = runADB(["shell", "settings", "put", "global", "adb_allowed_connection_time", "0"], serial: serial, ignoreDefaultSerial: (serial != nil))
        provisionPairKeyToDevice(serial: serial, forceStageApk: installedApk)
        ensurePhoneDaemonRunningLocked(forceReplaceBinary: true, serial: serial)
        if launchOnPhone {
            _ = runADB(["shell", "am", "start", "-n", "com.fold8.dex/.MainActivity"], serial: serial, ignoreDefaultSerial: (serial != nil))
        }
        refreshStatus()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        if let logo = appLogoImage() {
            NSApp.applicationIconImage = logo
        }
        buildWindow()
        buildMenuBarStatusItem()
        setupNativeNotifications()
        startMacUdpTriggerListener()
        refreshStatus()
        pollContinuityState()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            guard let self = self else { return }
            if self.wfdSession == nil {
                self.refreshStatus()
            } else {
                self.checkActiveSessionTransportSwitch()
            }
            // Adaptive Zero-Drain Continuity Polling:
            // - Idle (no active mirror, no proximity auto-lock): poll only once every 30s so phone Wi-Fi sleeps deeply in Doze.
            //   (Real-time notifications & Share-to-Mac links still arrive instantaneously via UDP push on :7237.)
            // - Active streaming: poll once every 6s.
            // - Proximity Auto-Lock enabled: poll once every 8s.
            let now = ProcessInfo.processInfo.systemUptime
            let interval: TimeInterval = (self.wfdSession != nil) ? 6.0 : (self.proximityAutoLockEnabled ? 8.0 : 30.0)
            if (now - self.lastContinuityPollTime) >= interval {
                self.lastContinuityPollTime = now
                self.pollContinuityState()
            }
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    private func phoneMirrorWindowSize(for logicalSize: NSSize) -> NSSize {
        let w = max(100.0, logicalSize.width)
        let h = max(100.0, logicalSize.height)
        let aspect = w / h
        let topSlot = PhoneMirrorHoverRootView.topSlotHeight
        if aspect < 0.85 {
            // Portrait (Folded cover screen 1248x1972 or rotated inner screen)
            let targetH: CGFloat = 740.0
            return NSSize(width: round(targetH * aspect), height: targetH + topSlot)
        } else if aspect > 1.15 {
            // Landscape (Unfolded inner screen 2448x1848 or rotated cover screen)
            let targetW: CGFloat = 860.0
            return NSSize(width: targetW, height: round(targetW / aspect) + topSlot)
        } else {
            let targetH: CGFloat = 720.0
            return NSSize(width: round(targetH * aspect), height: targetH + topSlot)
        }
    }

    func windowWillResize(_ sender: NSWindow, to frameSize: NSSize) -> NSSize {
        guard sender == dexWindow, wfdSession?.wfdMode == 0 else { return frameSize }
        let topSlot = PhoneMirrorHoverRootView.topSlotHeight
        let aspect = max(0.2, phoneLogicalSize.width / max(1.0, phoneLogicalSize.height))
        let phoneH = max(320.0, frameSize.height - topSlot)
        let lockedW = max(280.0, round(phoneH * aspect))
        return NSSize(width: lockedW, height: round(lockedW / aspect) + topSlot)
    }

    private func pollAndApplyPhoneDisplaySize() {
        guard let active = wfdSession, active.isRunning, active.wfdMode == 0 else { return }
        guard let resp = sendDaemonCommandSync("GET_PHONE_DISPLAY_SIZE"),
              resp.hasPrefix("DISPLAY_SIZE:") else { return }
        let dims = String(resp.dropFirst("DISPLAY_SIZE:".count)).components(separatedBy: "x")
        guard dims.count == 2,
              let pw = Double(dims[0]), let ph = Double(dims[1]),
              pw >= 400, ph >= 400 else { return }
        let newSize = NSSize(width: pw, height: ph)
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            let changed = abs(self.phoneLogicalSize.width - newSize.width) > 2.0 ||
                          abs(self.phoneLogicalSize.height - newSize.height) > 2.0
            self.phoneLogicalSize = newSize
            let isInnerNow = (max(newSize.width, newSize.height) > 2100.0 && min(newSize.width, newSize.height) > 1600.0)
            if self.selectedFoldInnerScreen != isInnerNow {
                self.selectedFoldInnerScreen = isInnerNow
                self.updateToggleUI()
            }
            if let v = self.dexView, v.isPhoneMirrorMode {
                if abs(v.phoneDisplayWidth - newSize.width) > 1.0 || abs(v.phoneDisplayHeight - newSize.height) > 1.0 {
                    v.phoneDisplayWidth = newSize.width
                    v.phoneDisplayHeight = newSize.height
                    v.needsLayout = true
                    v.layoutSubtreeIfNeeded()
                }
            }
            if changed, let win = self.dexWindow, self.wfdSession?.wfdMode == 0 {
                let ideal = self.phoneMirrorWindowSize(for: newSize)
                let curFrame = win.frame
                win.setContentSize(ideal)
                let newFrame = win.frame
                let nx = curFrame.midX - (newFrame.width / 2.0)
                let ny = curFrame.midY - (newFrame.height / 2.0)
                win.setFrameOrigin(NSPoint(x: nx, y: ny))
            }
        }
    }

    private func checkActiveSessionTransportSwitch() {
        guard !isSwitchingTransport, let curSession = wfdSession, curSession.isRunning else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self, !self.isSwitchingTransport, let active = self.wfdSession, active.isRunning else { return }
            let usbSerial = self.detectPhysicalUSBCableSerial()
            if active.useWifiLAN, active.wfdMode == 2, let serial = usbSerial {
                // USB-C cable was plugged in while running DeX wirelessly -> switch immediately to wired USB-C
                DispatchQueue.main.async {
                    guard !self.isSwitchingTransport, let s = self.wfdSession, s.useWifiLAN, s.wfdMode == 2 else { return }
                    self.isSwitchingTransport = true
                    self.activeSerial = serial
                    SamportLogger.shared.log("TRANSPORT", "USB-C plugged in mid-DeX -> switching to wired USB-C")
                    self.statusLabel.stringValue = self.tr("Đang chuyển sang Có dây USB-C...", "Switching to USB-C Wired...")
                    self.openDeXDisplayWindow(useWifiLAN: false, phoneIP: "127.0.0.1", fps: 60, alreadyTriggeredOnPhone: false)
                    self.isSwitchingTransport = false
                }
                return
            }
            if active.wfdMode == 0 {
                self.pollAndApplyPhoneDisplaySize()
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        if udpTriggerFD >= 0 {
            close(udpTriggerFD)
            udpTriggerFD = -1
        }
        let s = wfdSession
        wfdSession = nil
        s?.suppressDisconnectCleanup = true
        s?.stop()
        _ = sendDaemonCommandSync("STOP_WFD_DEX")
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Keep Samport Continuity Suite active in the macOS Menu Bar even when windows are closed
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if let dWin = dexWindow {
            dWin.makeKeyAndOrderFront(nil)
            return true
        }
        if !flag {
            window?.makeKeyAndOrderFront(nil)
        }
        return true
    }

    private func showControlWindowAfterRemoteEnded() {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            if self.wfdSession == nil && self.dexWindow == nil && !self.isSwitchingTransport {
                self.window?.makeKeyAndOrderFront(nil)
                NSApp.activate(ignoringOtherApps: true)
            }
        }
    }

    func buildWindow() {
        let rect = NSRect(x: 0, y: 0, width: 300, height: 292)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        window.title = "Samport"
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = true
        window.backgroundColor = NSColor(calibratedRed: 7.0/255.0, green: 11.0/255.0, blue: 42.0/255.0, alpha: 1.0)
        window.center()

        guard let content = window.contentView else { return }
        let activeBlue = NSColor(calibratedRed: 37.0/255.0, green: 99.0/255.0, blue: 235.0/255.0, alpha: 1.0).cgColor

        if let logo = appLogoImage() {
            let iconView = NSImageView(frame: NSRect(x: (rect.width - 76) / 2, y: 180, width: 76, height: 76))
            iconView.image = logo
            iconView.imageScaling = .scaleProportionallyUpOrDown
            content.addSubview(iconView)
            self.logoImageView = iconView
        }

        let titleLabel = NSTextField(labelWithString: "Samport")
        titleLabel.font = NSFont.systemFont(ofSize: 22, weight: .bold)
        titleLabel.textColor = .white
        titleLabel.alignment = .center
        titleLabel.frame = NSRect(x: 20, y: 142, width: rect.width - 40, height: 28)
        content.addSubview(titleLabel)
        self.titleLabelField = titleLabel

        statusLabel = NSTextField(labelWithString: tr("Bấm Bắt đầu trên điện thoại", "Tap Start on your phone"))
        statusLabel.font = NSFont.systemFont(ofSize: 12.5, weight: .medium)
        statusLabel.textColor = NSColor(calibratedWhite: 0.62, alpha: 1.0)
        statusLabel.alignment = .center
        statusLabel.lineBreakMode = .byTruncatingTail
        statusLabel.frame = NSRect(x: 16, y: 112, width: rect.width - 32, height: 20)
        content.addSubview(statusLabel)

        let btnFrame = NSRect(x: (rect.width - 208) / 2, y: 38, width: 208, height: 46)
        toggleBgView = NSView(frame: btnFrame)
        toggleBgView.wantsLayer = true
        toggleBgView.layer?.cornerRadius = 23
        toggleBgView.layer?.backgroundColor = activeBlue
        content.addSubview(toggleBgView)

        toggleTitleField = NSTextField(labelWithString: tr("Kết nối", "Connect"))
        toggleTitleField.font = NSFont.systemFont(ofSize: 15.5, weight: .semibold)
        toggleTitleField.textColor = .white
        toggleTitleField.alignment = .center
        toggleTitleField.frame = NSRect(x: 0, y: 12, width: btnFrame.width, height: 22)
        toggleBgView.addSubview(toggleTitleField)

        toggleButton = NSButton(frame: btnFrame)
        toggleButton.title = ""
        toggleButton.isTransparent = true
        toggleButton.isBordered = false
        toggleButton.keyEquivalent = "\r"
        toggleButton.target = self
        toggleButton.action = #selector(toggleDeXClicked)
        content.addSubview(toggleButton)

        SamportLogger.shared.log("APP", "Samport macOS launched (log: \(SamportLogger.shared.logFileURL.path))")
        updateToggleUI()
        window.makeKeyAndOrderFront(nil)
    }

    @objc func selectFoldCoverClicked() {
        switchFoldScreen(inner: false)
    }

    @objc func selectFoldInnerClicked() {
        switchFoldScreen(inner: true)
    }

    @objc func selectResAutoClicked() { applyDeXResolution("auto") }
    @objc func selectRes1080Clicked() { applyDeXResolution("1080p") }
    @objc func selectRes1440Clicked() { applyDeXResolution("1440p") }
    @objc func selectRes4KClicked()   { applyDeXResolution("4k") }

    private func applyDeXResolution(_ pref: String) {
        let changed = (dexResolutionPreference != pref)
        dexResolutionPreference = pref
        updateToggleUI()
        rebuildMenuBarMenu()
        if changed, let oldSession = wfdSession, oldSession.wfdMode == 2 {
            let wasWifi = oldSession.useWifiLAN
            let targetHost = oldSession.phoneIP
            let savedFrame = dexWindow?.frame
            SamportLogger.shared.log("CONNECT", "Switching active DeX resolution to \(pref) (restarting session cleanly)")
            statusLabel.stringValue = tr("Đang đổi độ phân giải...", "Switching resolution...")
            isSwitchingTransport = true
            wfdSession = nil
            oldSession.suppressDisconnectCleanup = true
            oldSession.stop()
            closeDeXWindowSafely()
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self = self else { return }
                _ = self.sendDaemonCommandSync("STOP_WFD_DEX")
                Thread.sleep(forTimeInterval: 0.45)
                DispatchQueue.main.async {
                    defer { self.isSwitchingTransport = false }
                    guard self.wfdSession == nil && !self.userInitiatedStop else { return }
                    self.openDeXDisplayWindow(
                        useWifiLAN: wasWifi,
                        phoneIP: targetHost,
                        fps: 60,
                        alreadyTriggeredOnPhone: false,
                        preservedFrame: savedFrame
                    )
                    self.updateToggleUI()
                }
            }
        }
    }

    private func switchFoldScreen(inner: Bool) {
        selectedFoldInnerScreen = inner
        let targetLogical = inner ? NSSize(width: 2448, height: 1848) : NSSize(width: 1248, height: 1972)
        phoneLogicalSize = targetLogical
        updateToggleUI()

        if let v = dexView, v.isPhoneMirrorMode {
            v.phoneDisplayWidth = targetLogical.width
            v.phoneDisplayHeight = targetLogical.height
            v.needsLayout = true
            v.layoutSubtreeIfNeeded()
        }
        if let win = dexWindow, wfdSession?.wfdMode == 0 {
            let ideal = phoneMirrorWindowSize(for: targetLogical)
            let curFrame = win.frame
            win.setContentSize(ideal)
            let newFrame = win.frame
            let nx = curFrame.midX - (newFrame.width / 2.0)
            let ny = curFrame.midY - (newFrame.height / 2.0)
            win.setFrameOrigin(NSPoint(x: nx, y: ny))
        }

        if wfdSession != nil && wfdSession?.wfdMode == 0 {
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self = self else { return }
                _ = self.sendDaemonCommandSync(inner ? "SET_FOLD_SCREEN:INNER" : "SET_FOLD_SCREEN:OUTER")
                self.pollAndApplyPhoneDisplaySize()
            }
        }
    }

    func updateToggleUI() {
        DispatchQueue.main.async {
            let activeBlue = NSColor(calibratedRed: 37.0/255.0, green: 99.0/255.0, blue: 235.0/255.0, alpha: 1.0).cgColor
            let dangerRed = NSColor(calibratedRed: 218.0/255.0, green: 54.0/255.0, blue: 51.0/255.0, alpha: 1.0).cgColor
            let mutedText = NSColor(calibratedWhite: 0.65, alpha: 1.0)
            let readyCyan = NSColor(calibratedRed: 56.0/255.0, green: 189.0/255.0, blue: 248.0/255.0, alpha: 1.0)

            self.titlebarFoldCoverLabel?.stringValue = self.tr("Màn ngoài", "Cover")
            self.titlebarFoldInnerLabel?.stringValue = self.tr("Màn trong", "Inner")
            self.titlebarFoldPillView?.isHidden = !self.phoneIsFoldable

            if self.selectedFoldInnerScreen {
                self.titlebarFoldInnerBgView?.layer?.backgroundColor = activeBlue
                self.titlebarFoldInnerLabel?.textColor = .white
                self.titlebarFoldCoverBgView?.layer?.backgroundColor = NSColor.clear.cgColor
                self.titlebarFoldCoverLabel?.textColor = mutedText
            } else {
                self.titlebarFoldCoverBgView?.layer?.backgroundColor = activeBlue
                self.titlebarFoldCoverLabel?.textColor = .white
                self.titlebarFoldInnerBgView?.layer?.backgroundColor = NSColor.clear.cgColor
                self.titlebarFoldInnerLabel?.textColor = mutedText
            }

            let nowUptime = ProcessInfo.processInfo.systemUptime
            let slateBg = NSColor(calibratedRed: 51.0/255.0, green: 65.0/255.0, blue: 85.0/255.0, alpha: 1.0).cgColor
            let btnTitle: String
            if self.isConnecting {
                self.statusLabel.stringValue = self.connectProgressText.isEmpty
                    ? self.tr("Đang kết nối...", "Connecting...")
                    : self.connectProgressText
                self.statusLabel.textColor = readyCyan
                btnTitle = self.tr("Hủy", "Cancel")
                self.toggleBgView.layer?.backgroundColor = slateBg
            } else if let s = self.wfdSession {
                if s.wfdMode == 0 {
                    self.statusLabel.stringValue = s.useWifiLAN
                        ? self.tr("Đang chiếu \(self.phoneDeviceName) (Wi-Fi)", "Mirroring \(self.phoneDeviceName) (Wi-Fi)")
                        : self.tr("Đang chiếu \(self.phoneDeviceName) (USB-C)", "Mirroring \(self.phoneDeviceName) (USB-C)")
                } else {
                    self.statusLabel.stringValue = s.useWifiLAN
                        ? self.tr("Đang phát DeX (Wi-Fi)", "DeX Active (Wi-Fi)")
                        : self.tr("Đang phát DeX (USB-C)", "DeX Active (USB-C)")
                }
                self.statusLabel.textColor = .systemGreen
                btnTitle = self.tr("Ngắt kết nối", "Disconnect")
                self.toggleBgView.layer?.backgroundColor = dangerRed
            } else if !self.lastConnectError.isEmpty && nowUptime < self.lastConnectErrorUntil {
                self.statusLabel.stringValue = self.lastConnectError
                self.statusLabel.textColor = .systemOrange
                btnTitle = self.tr("Kết nối", "Connect")
                self.toggleBgView.layer?.backgroundColor = activeBlue
            } else if self.phoneRemoteReady && self.phoneDaemonAlive {
                let modeName = (self.phonePreferredMode == 0) ? "Mirror" : "DeX"
                self.statusLabel.stringValue = self.tr("Sẵn sàng • \(modeName)", "Ready • \(modeName)")
                self.statusLabel.textColor = readyCyan
                btnTitle = self.tr("Kết nối", "Connect")
                self.toggleBgView.layer?.backgroundColor = activeBlue
            } else if self.phoneApkReachable || self.activeSerial != nil || self.phoneBatteryPercent >= 0 {
                self.statusLabel.stringValue = self.tr("Bấm Bắt đầu trên điện thoại", "Tap Start on your phone")
                self.statusLabel.textColor = mutedText
                btnTitle = self.tr("Kết nối", "Connect")
                self.toggleBgView.layer?.backgroundColor = activeBlue
            } else {
                self.statusLabel.stringValue = self.tr("Chưa tìm thấy điện thoại", "Phone not found")
                self.statusLabel.textColor = mutedText
                btnTitle = self.tr("Kết nối", "Connect")
                self.toggleBgView.layer?.backgroundColor = activeBlue
            }
            self.toggleTitleField.stringValue = btnTitle
            self.toggleButton.setAccessibilityLabel(btnTitle)
            self.toggleButton.setAccessibilityTitle(btnTitle)
            self.updateMenuBarUI()
        }
    }

    func runController(_ args: [String]) -> (code: Int32, out: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = [controllerScriptPath()] + args
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
        proc.environment = env

        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            let str = String(data: data, encoding: .utf8) ?? ""
            return (proc.terminationStatus, str)
        } catch {
            return (-1, error.localizedDescription)
        }
    }

    func refreshStatus() {
        DispatchQueue.global(qos: .utility).async {
            let now = ProcessInfo.processInfo.systemUptime
            let usbSerial = self.detectPhysicalUSBCableSerial()
            if let serial = usbSerial {
                self.setActiveSerial(serial)
                if self.autoProvisionedSerial != serial {
                    self.autoProvisionedSerial = serial
                    self.provisionPhoneAppAndDaemon(launchOnPhone: true)
                }
                self.stateSyncLock.lock()
                let needForward = (self.usbForwardedSerial != serial)
                self.stateSyncLock.unlock()
                if needForward {
                    _ = self.runADB(["forward", "tcp:7240", "tcp:7240"], serial: serial, ignoreDefaultSerial: true)
                    self.stateSyncLock.lock()
                    self.usbForwardedSerial = serial
                    self.stateSyncLock.unlock()
                }
            } else {
                self.setActiveSerial(nil)
                self.stateSyncLock.lock()
                self.usbForwardedSerial = nil
                self.stateSyncLock.unlock()
            }

            // Only broadcast UDP discovery if we don't have a live phone IP or once every 12s
            var didRunProbe = false
            var udpProbe: (ip: String, hasPerm: Bool, daemonAlive: Bool, ready: Bool, mode: Int)? = nil
            if self.getActiveWifiIP() == nil || (now - self.lastUdpDiscoveryTime) >= 12.0 {
                self.lastUdpDiscoveryTime = now
                didRunProbe = true
                udpProbe = self.probePhoneAPKOverUDP()
            }

            DispatchQueue.main.async {
                if let probe = udpProbe {
                    self.phoneApkReachable = true
                    self.phoneDaemonAlive = probe.daemonAlive
                    self.phoneRemoteReady = probe.ready
                    self.phonePreferredMode = probe.mode
                    if self.wfdSession == nil {
                        self.selectedWfdMode = probe.mode
                    }
                    if !probe.ip.isEmpty {
                        self.setActiveWifiIP(probe.ip)
                    }
                } else if didRunProbe && usbSerial == nil && self.wfdSession == nil {
                    self.phoneApkReachable = false
                    if self.phoneBatteryPercent < 0 {
                        self.phoneDaemonAlive = false
                        self.phoneRemoteReady = false
                    }
                }
                self.updateToggleUI()
            }
        }
    }

    @objc func toggleDeXClicked() {
        if isConnecting {
            connectGeneration += 1
            isConnecting = false
            connectProgressText = ""
            SamportLogger.shared.log("CONNECT", "User cancelled pending connection attempt")
            updateToggleUI()
        } else if wfdSession != nil {
            stopDeXSession()
        } else {
            startDeXSession()
        }
    }

    private func setConnectError(_ msg: String) {
        DispatchQueue.main.async {
            self.isConnecting = false
            self.connectProgressText = ""
            self.lastConnectError = msg
            self.lastConnectErrorUntil = ProcessInfo.processInfo.systemUptime + 8.0
            self.updateToggleUI()
        }
    }

    private func startDeXSession() {
        if isConnecting { return }
        userInitiatedStop = false
        isConnecting = true
        lastConnectError = ""
        lastConnectErrorUntil = 0
        connectGeneration += 1
        let myGen = connectGeneration
        connectProgressText = tr("Đang kiểm tra trạng thái điện thoại...", "Checking phone status...")
        updateToggleUI()
        SamportLogger.shared.log("CONNECT", "User clicked Connect on Mac (gen=\(myGen))")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let isStillValid: () -> Bool = {
                var ok = false
                if Thread.isMainThread {
                    ok = (self.connectGeneration == myGen && self.isConnecting)
                } else {
                    DispatchQueue.main.sync {
                        ok = (self.connectGeneration == myGen && self.isConnecting)
                    }
                }
                return ok
            }

            let usbSerial = self.detectPhysicalUSBCableSerial()
            var useWifi = (usbSerial == nil)
            var targetIP = self.getActiveWifiIP() ?? ""
            var probeDaemonAlive = true

            if let serial = usbSerial {
                self.setActiveSerial(serial)
                if self.autoProvisionedSerial != serial {
                    self.autoProvisionedSerial = serial
                    self.provisionPhoneAppAndDaemon(launchOnPhone: false)
                }
                _ = self.runADB(["forward", "tcp:7240", "tcp:7240"], serial: serial, ignoreDefaultSerial: true)
                self.stateSyncLock.lock()
                self.usbForwardedSerial = serial
                self.stateSyncLock.unlock()
                useWifi = false
                SamportLogger.shared.log("CONNECT", "Selected USB-C transport (serial=\(serial))")
            } else {
                if let probe = self.probePhoneAPKOverUDP() {
                    targetIP = probe.ip
                    probeDaemonAlive = probe.daemonAlive
                    self.setActiveWifiIP(probe.ip)
                    DispatchQueue.main.async {
                        self.phoneApkReachable = true
                        self.phoneDaemonAlive = probe.daemonAlive
                        self.phoneRemoteReady = probe.ready
                        self.phonePreferredMode = probe.mode
                    }
                }
                guard isStillValid() else { return }
                guard !targetIP.isEmpty else {
                    SamportLogger.shared.log("CONNECT", "Failed: phone not found on USB or Wi-Fi")
                    self.setConnectError(self.tr("Không tìm thấy điện thoại", "Phone not found"))
                    return
                }
                SamportLogger.shared.log("CONNECT", "Selected Wi-Fi transport (ip=\(targetIP), daemonAlive=\(probeDaemonAlive))")
            }

            guard isStillValid() else { return }
            let connectHost = useWifi ? targetIP : "127.0.0.1"

            // Step 1: Query phone's passive Ready state & DeX/Mirror toggle from daemon
            var cfgResp: String? = nil
            var authMismatch = false
            if !useWifi || probeDaemonAlive {
                for attempt in 0..<3 {
                    guard isStillValid() else { return }
                    if let r = self.sendDaemonCommandToHost(host: connectHost, cmd: "GET_REMOTE_CONFIG") {
                        if r.hasPrefix("REMOTE_CONFIG:") {
                            cfgResp = r
                            break
                        }
                        if r.hasPrefix("ERR:AUTH_") || r == "ERR:NOT_PAIRED" {
                            authMismatch = true
                            break
                        }
                    }
                    if attempt < 2 { Thread.sleep(forTimeInterval: 0.25) }
                }
            }

            if authMismatch {
                SamportLogger.shared.log("CONNECT", "Auth v2 key mismatch at \(connectHost):7240")
                let msg = self.tr(
                    "Khóa bảo mật không khớp — cắm cáp USB 1 lần để ghép nối lại",
                    "Pairing key mismatch — plug in USB once to re-pair"
                )
                self.setConnectError(msg)
                return
            }

            // Step 1b: If daemon is unreachable (e.g. post-reboot or daemon exited), automatically recover it!
            if cfgResp == nil {
                guard isStillValid() else { return }
                DispatchQueue.main.async {
                    guard self.connectGeneration == myGen && self.isConnecting else { return }
                    self.connectProgressText = self.tr("Đang khởi động lại dịch vụ điện thoại...", "Recovering phone service...")
                    self.updateToggleUI()
                }
                let recovered = self.recoverPhoneDaemonIfNeeded(useWifi: useWifi, usbSerial: usbSerial, wifiIP: targetIP)
                if recovered {
                    for attempt in 0..<5 {
                        guard isStillValid() else { return }
                        if let r = self.sendDaemonCommandToHost(host: connectHost, cmd: "GET_REMOTE_CONFIG"),
                           r.hasPrefix("REMOTE_CONFIG:") {
                            cfgResp = r
                            break
                        }
                        if attempt < 4 { Thread.sleep(forTimeInterval: 0.25) }
                    }
                }
            }

            guard isStillValid() else { return }
            guard let validCfgResp = cfgResp else {
                SamportLogger.shared.log("CONNECT", "Daemon unreachable at \(connectHost):7240 even after recovery attempt")
                DispatchQueue.main.async { self.phoneDaemonAlive = false }
                let msg = useWifi
                    ? self.tr("Dịch vụ điện thoại chưa chạy — cắm cáp USB 1 lần để khởi chạy", "Phone service offline — plug in USB once to start")
                    : self.tr("Không kết nối được dịch vụ điện thoại", "Cannot reach phone service")
                self.setConnectError(msg)
                return
            }

            let cfgParts = validCfgResp.dropFirst("REMOTE_CONFIG:".count).components(separatedBy: ":")
            let ready = (cfgParts.count >= 1) && (cfgParts[0].trimmingCharacters(in: .whitespacesAndNewlines) == "1")
            let mode = (cfgParts.count >= 2 && cfgParts[1].trimmingCharacters(in: .whitespacesAndNewlines) == "0") ? 0 : 2

            DispatchQueue.main.async {
                self.phoneDaemonAlive = true
                self.phoneRemoteReady = ready
                self.phonePreferredMode = mode
                self.selectedWfdMode = mode
            }

            guard ready else {
                SamportLogger.shared.log("CONNECT", "Blocked: phone is NOT Ready (user must tap Start on phone)")
                self.setConnectError(self.tr("Mở Samport trên điện thoại và bấm Bắt đầu", "Open Samport on phone and tap Start"))
                DispatchQueue.main.async {
                    self.showFloatingToastBanner(
                        title: self.tr("Điện thoại chưa sẵn sàng", "Phone Not Ready"),
                        subtitle: self.tr("Mở Samport trên điện thoại, chọn DeX/Mirror rồi bấm Bắt đầu", "Open Samport on your phone, select DeX/Mirror, then tap Start"),
                        body: "",
                        isOTP: false
                    )
                }
                return
            }

            // Step 2: Launch DeX or Mirror directly.
            // In Mirror mode, Android OS itself handles Lockscreen (fingerprint / passcode) natively;
            // once Android OS unlocks, Fold8DeXDaemon automatically shows the remote status curtain!
            let modeLabel = (mode == 0) ? "Mirror" : "DeX"
            SamportLogger.shared.log("CONNECT", "Phone Ready in \(modeLabel) mode -> launching \(modeLabel) window (gen=\(myGen))")
            DispatchQueue.main.async {
                guard self.connectGeneration == myGen && self.isConnecting else { return }
                self.isConnecting = false
                self.connectProgressText = ""
                self.openDeXDisplayWindow(useWifiLAN: useWifi, phoneIP: connectHost, fps: 60, alreadyTriggeredOnPhone: false, authToken: "")
                self.updateToggleUI()
            }
        }
    }

    private func sendDaemonCommandToHost(host: String, cmd: String, recvTimeoutSec: Int = 5) -> String? {
        let fd = connectTCPSocket(host: host, port: 7240, timeoutSec: 3)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var tv = timeval(tv_sec: recvTimeoutSec, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        let cmdBytes = Array(cmd.utf8)
        guard let packet = SamportCrypto.shared.buildTcpAuthPreamble(innerMagic: "CMD\n", cmdBytes: cmdBytes),
              sendAll(fd: fd, bytes: packet) else { return nil }
        var respData = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = recv(fd, &buf, buf.count, 0)
            if n > 0 {
                respData.append(buf, count: n)
                if respData.contains(0x0A) { break }
            } else {
                break
            }
        }
        guard !respData.isEmpty,
              let s = String(data: respData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !s.isEmpty else { return nil }
        return s
    }

    private func stopDeXSession() {
        SamportLogger.shared.log("SESSION", "User clicked Disconnect on Mac")
        userInitiatedStop = true
        isConnecting = false
        connectGeneration += 1
        connectProgressText = ""
        let s = wfdSession
        wfdSession = nil
        s?.suppressDisconnectCleanup = true
        s?.stop()
        closeDeXWindowSafely()
        if let ip = getActiveWifiIP(), !ip.isEmpty {
            sendUDPToPhoneAPK(phoneIP: ip, message: "MAC_REQUEST_STOP")
        }
        let wasWired = (s?.useWifiLAN == false)
        let serial = getActiveSerial()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            _ = self.sendDaemonCommandSync("STOP_WFD_DEX")
            if wasWired, let ser = serial, !ser.isEmpty {
                _ = self.runADB(["forward", "--remove-all"], serial: ser, ignoreDefaultSerial: true)
                _ = self.runADB(["reverse", "--remove-all"], serial: ser, ignoreDefaultSerial: true)
                self.stateSyncLock.lock()
                self.usbForwardedSerial = nil
                self.stateSyncLock.unlock()
            }
            self.refreshStatus()
        }
        updateToggleUI()
        showControlWindowAfterRemoteEnded()
    }

    private func closeDeXWindowSafely() {
        guard let win = dexWindow else { return }
        dexWindow = nil
        dexView = nil
        titlebarFoldPillView = nil
        titlebarFoldCoverBgView = nil
        titlebarFoldInnerBgView = nil
        titlebarFoldCoverLabel = nil
        titlebarFoldInnerLabel = nil
        win.delegate = nil
        win.orderOut(nil)
    }

    private func attachFoldScreenPill(to headerView: NSView) {
        let pillW: CGFloat = 158
        let pillH: CGFloat = 22
        let pill = NSView(frame: NSRect(x: max(84, headerView.bounds.width - pillW - 10), y: (headerView.bounds.height - pillH) / 2.0, width: pillW, height: pillH))
        pill.autoresizingMask = [.minXMargin]
        pill.wantsLayer = true
        pill.layer?.cornerRadius = 11
        pill.layer?.backgroundColor = NSColor(calibratedRed: 17.0/255.0, green: 24.0/255.0, blue: 60.0/255.0, alpha: 0.92).cgColor
        pill.isHidden = !phoneIsFoldable
        headerView.addSubview(pill)
        self.titlebarFoldPillView = pill

        let coverFrame = NSRect(x: 2, y: 2, width: 76, height: 18)
        let coverBg = NSView(frame: coverFrame)
        coverBg.wantsLayer = true
        coverBg.layer?.cornerRadius = 9
        pill.addSubview(coverBg)

        let coverLbl = NSTextField(labelWithString: tr("Màn ngoài", "Cover"))
        coverLbl.font = NSFont.boldSystemFont(ofSize: 11)
        coverLbl.alignment = .center
        coverLbl.frame = NSRect(x: 0, y: 2, width: coverFrame.width, height: 14)
        coverBg.addSubview(coverLbl)

        let btnCover = NSButton(frame: coverFrame)
        btnCover.title = ""
        btnCover.isTransparent = true
        btnCover.isBordered = false
        btnCover.target = self
        btnCover.action = #selector(selectFoldCoverClicked)
        pill.addSubview(btnCover)

        let innerFrame = NSRect(x: 80, y: 2, width: 76, height: 18)
        let innerBg = NSView(frame: innerFrame)
        innerBg.wantsLayer = true
        innerBg.layer?.cornerRadius = 9
        pill.addSubview(innerBg)

        let innerLbl = NSTextField(labelWithString: tr("Màn trong", "Inner"))
        innerLbl.font = NSFont.boldSystemFont(ofSize: 11)
        innerLbl.alignment = .center
        innerLbl.frame = NSRect(x: 0, y: 2, width: innerFrame.width, height: 14)
        innerBg.addSubview(innerLbl)

        let btnInner = NSButton(frame: innerFrame)
        btnInner.title = ""
        btnInner.isTransparent = true
        btnInner.isBordered = false
        btnInner.target = self
        btnInner.action = #selector(selectFoldInnerClicked)
        pill.addSubview(btnInner)

        self.titlebarFoldCoverBgView = coverBg
        self.titlebarFoldInnerBgView = innerBg
        self.titlebarFoldCoverLabel = coverLbl
        self.titlebarFoldInnerLabel = innerLbl
    }

    private func openDeXDisplayWindow(useWifiLAN: Bool, phoneIP: String, fps: Int, alreadyTriggeredOnPhone: Bool = false, authToken: String = "", preservedFrame: NSRect? = nil) {
        let prevMode = wfdSession?.wfdMode
        if let prevSession = wfdSession {
            wfdSession = nil
            prevSession.suppressDisconnectCleanup = true
            prevSession.stop()
        }
        let sameModeAsPrev = (prevMode != nil && prevMode == selectedWfdMode)
        let previousFrame = preservedFrame ?? (sameModeAsPrev ? dexWindow?.frame : nil)
        closeDeXWindowSafely()

        let isPhoneMode = (selectedWfdMode == 0)
        if isPhoneMode {
            phoneLogicalSize = selectedFoldInnerScreen
                ? NSSize(width: 2448, height: 1848)
                : NSSize(width: 1248, height: 1972)
        }
        let defaultSize = isPhoneMode
            ? phoneMirrorWindowSize(for: phoneLogicalSize)
            : NSSize(width: 1360, height: 765)
        let winRect = previousFrame ?? NSRect(x: 0, y: 0, width: defaultSize.width, height: defaultSize.height)
        let style: NSWindow.StyleMask = isPhoneMode
            ? [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
            : [.titled, .closable, .miniaturizable, .resizable]
        let dWin = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: winRect.width, height: winRect.height),
            styleMask: style,
            backing: .buffered,
            defer: false
        )
        dWin.isReleasedWhenClosed = false
        dWin.title = isPhoneMode ? tr("Samport — Điện thoại", "Samport — Phone Mirror") : "Samport — Samsung DeX"
        dWin.minSize = isPhoneMode ? NSSize(width: 280, height: 360) : NSSize(width: 800, height: 450)
        if isPhoneMode {
            dWin.titlebarAppearsTransparent = true
            dWin.titleVisibility = .hidden
            dWin.isMovableByWindowBackground = false
            dWin.isOpaque = false
            dWin.backgroundColor = .clear
            dWin.hasShadow = true
            dWin.acceptsMouseMovedEvents = true
        } else {
            dWin.backgroundColor = .black
            dWin.acceptsMouseMovedEvents = true
        }
        dWin.collectionBehavior = [.fullScreenPrimary, .managed]
        dWin.delegate = self
        if let prev = previousFrame {
            dWin.setFrame(prev, display: true)
        } else {
            dWin.center()
        }

        let vView = DeXInteractiveView(frame: NSRect(x: 0, y: 0, width: winRect.width, height: winRect.height))
        vView.isPhoneMirrorMode = isPhoneMode
        vView.isWifiLAN = useWifiLAN
        vView.phoneDisplayWidth = phoneLogicalSize.width
        vView.phoneDisplayHeight = phoneLogicalSize.height
        vView.autoresizingMask = [.width, .height]
        vView.onSpecialKeyEvent = { [weak self] keyCode in
            self?.sendDeXKeyEvent(keyCode)
        }
        vView.onRightClick = { [weak self] x, y in
            self?.sendDeXRightClick(x: x, y: y)
        }
        vView.onCommitTextSync = { [weak self] delCount, text in
            self?.commitTextSync(deleteCount: delCount, text: text)
        }
        vView.onCommandShortcut = { [weak self] action in
            self?.handleCommandShortcut(action)
        }
        vView.onFilesDropped = { [weak self] urls in
            self?.handleFilesDropped(urls)
        }

        if isPhoneMode {
            // iPhone-Mirroring-style rounded phone bezel with floating pop-up titlebar ABOVE the bezel (0% overlap with Android status bar)
            let hoverRoot = PhoneMirrorHoverRootView(frame: NSRect(x: 0, y: 0, width: winRect.width, height: winRect.height))
            hoverRoot.autoresizingMask = [.width, .height]
            hoverRoot.attachPhoneView(vView)
            attachFoldScreenPill(to: hoverRoot.hoverHeaderView)
            dWin.contentView = hoverRoot
            dWin.invalidateShadow()
            hoverRoot.setTrafficLightsVisible(false, animated: false)
        } else {
            guard let content = dWin.contentView else { return }
            vView.frame = content.bounds
            content.addSubview(vView)
        }

        self.dexWindow = dWin
        self.dexView = vView
        // Hide the main Samport control window while the remote DeX / Phone Mirror window is active
        self.window?.orderOut(nil)
        dWin.makeKeyAndOrderFront(nil)
        dWin.makeFirstResponder(vView)

        let resSpec = dexResolutionSpec()
        let effW = isPhoneMode ? 1920 : resSpec.width
        let effH = isPhoneMode ? 1080 : resSpec.height
        let effFps = isPhoneMode ? fps : resSpec.fps
        // Weak wrapper breaks the strong retain cycle between WFDSinkSession and its onSessionEnded closure!
        final class WeakSessionBox { weak var session: WFDSinkSession? }
        let weakBox = WeakSessionBox()
        let session = WFDSinkSession(
            useWifiLAN: useWifiLAN,
            phoneIP: phoneIP,
            notifyPhoneIP: getActiveWifiIP() ?? phoneIP,
            targetWidth: effW,
            targetHeight: effH,
            fps: effFps,
            wfdMode: selectedWfdMode,
            foldInnerScreen: selectedFoldInnerScreen,
            alreadyTriggeredOnPhone: alreadyTriggeredOnPhone,
            authToken: authToken,
            displayLayer: vView.displayLayer,
            runADBCommand: { [weak self] args in
                self?.runADB(args) ?? ""
            },
            sendDaemonCommand: { [weak self] cmd in
                self?.sendDaemonCommandSync(cmd)
            },
            sendPhoneUDP: { [weak self] ip, msg in
                self?.sendUDPToPhoneAPK(phoneIP: ip, message: msg)
            },
            onLog: { msg in
                SamportLogger.shared.log("WFD", msg)
            },
            onStatusUpdate: { [weak self] status in
                guard let self = self, !isPhoneMode else { return }
                DispatchQueue.main.async {
                    self.dexWindow?.title = "Samport — \(status)"
                }
            },
            onSessionEnded: { [weak self] in
                guard let self = self else { return }
                guard let endedSession = weakBox.session, self.wfdSession === endedSession else { return }
                let wasWiredUSB = !endedSession.useWifiLAN
                let wasUserStop = self.userInitiatedStop
                let savedFrame = self.dexWindow?.frame
                self.wfdSession = nil
                self.closeDeXWindowSafely()
                self.updateToggleUI()

                if wasWiredUSB && !wasUserStop && !self.isSwitchingTransport {
                    DispatchQueue.global(qos: .userInitiated).async {
                        if self.detectPhysicalUSBCableSerial() == nil {
                            let probe = self.probePhoneAPKOverUDP()
                            let wifiIP = probe?.ip ?? (self.getActiveWifiIP() ?? "")
                            var readyOnPhone = false
                            if !wifiIP.isEmpty,
                               let cfg = self.sendDaemonCommandToHost(host: wifiIP, cmd: "GET_REMOTE_CONFIG"),
                               cfg.hasPrefix("REMOTE_CONFIG:") {
                                let p = cfg.dropFirst("REMOTE_CONFIG:".count).components(separatedBy: ":")
                                readyOnPhone = (p.count >= 1 && p[0].trimmingCharacters(in: .whitespacesAndNewlines) == "1")
                            }
                            DispatchQueue.main.async {
                                if !wifiIP.isEmpty {
                                    self.setActiveWifiIP(wifiIP)
                                }
                                if !wifiIP.isEmpty && readyOnPhone && self.wfdSession == nil && !self.userInitiatedStop {
                                    let modeName = (endedSession.wfdMode == 0) ? "Mirror" : "DeX"
                                    SamportLogger.shared.log("TRANSPORT", "USB-C unplugged mid-\(modeName) -> handing over to Wi-Fi (\(wifiIP))")
                                    self.selectedWfdMode = endedSession.wfdMode
                                    self.statusLabel.stringValue = self.tr("Đang chuyển sang Không dây...", "Switching to Wireless...")
                                    self.openDeXDisplayWindow(
                                        useWifiLAN: true,
                                        phoneIP: wifiIP,
                                        fps: 60,
                                        alreadyTriggeredOnPhone: false,
                                        preservedFrame: savedFrame
                                    )
                                    self.updateToggleUI()
                                } else {
                                    self.showControlWindowAfterRemoteEnded()
                                    self.refreshStatus()
                                }
                            }
                            return
                        }
                        DispatchQueue.main.async {
                            self.showControlWindowAfterRemoteEnded()
                            self.refreshStatus()
                        }
                    }
                } else {
                    SamportLogger.shared.log("SESSION", "Remote session ended (mode=\(endedSession.wfdMode == 0 ? "Mirror" : "DeX"))")
                    self.showControlWindowAfterRemoteEnded()
                    self.refreshStatus()
                }
            },
            onUSBForwardsCleared: { [weak self] in
                guard let self = self else { return }
                self.stateSyncLock.lock()
                self.usbForwardedSerial = nil
                self.stateSyncLock.unlock()
            }
        )
        weakBox.session = session
        session.demuxer.audioPlayer.isMuted = false
        session.demuxer.onVideoDimensionsChanged = { [weak self, weak session] w, h in
            session?.uibc.streamWidth = w
            session?.uibc.streamHeight = h
            if let v = self?.dexView {
                v.streamWidth = CGFloat(w)
                v.streamHeight = CGFloat(h)
                v.needsLayout = true
                v.layoutSubtreeIfNeeded()
            }
        }
        vView.uibc = session.uibc
        vView.daemonInput = session.daemonInput
        self.wfdSession = session
        session.start()
        updateToggleUI()

        if isPhoneMode {
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.85) { [weak self] in
                self?.pollAndApplyPhoneDisplaySize()
            }
        }
    }

    private func daemonTargetHosts() -> [String] {
        var hosts = [String]()
        stateSyncLock.lock()
        let usbFwd = usbForwardedSerial
        let wifiIP = activeWifiIP
        stateSyncLock.unlock()
        let isWired = (wfdSession?.useWifiLAN == false) || (wfdSession == nil && usbFwd != nil)
        if isWired {
            hosts.append("127.0.0.1")
        }
        if let ip = wifiIP, !ip.isEmpty, ip != "127.0.0.1", SamportCrypto.isValidIPv4(ip) {
            hosts.append(ip)
        }
        if !isWired {
            hosts.append("127.0.0.1")
        }
        return hosts
    }

    private func sendDaemonCommandSync(_ cmd: String) -> String? {
        let isLongCmd = cmd.hasPrefix("START_WFD_DEX:") || cmd == "STOP_WFD_DEX" || cmd.hasPrefix("SET_FOLD_SCREEN:")
        let recvTimeoutSec: Int = isLongCmd ? 6 : 2
        for host in daemonTargetHosts() {
            if let reply = sendDaemonCommandToHost(host: host, cmd: cmd, recvTimeoutSec: recvTimeoutSec) {
                return reply
            }
        }
        return nil
    }

    private func commitTextSync(deleteCount: Int, text: String) {
        let b64 = text.data(using: .utf8)?.base64EncodedString() ?? ""
        _ = sendDaemonCommandSync("COMMIT_TEXT:\(deleteCount):\(b64)")
    }

    private func handleCommandShortcut(_ action: String) {
        switch action {
        case "CAPTURE_SCREENSHOT":
            capturePhoneScreenshotToClipboard()
        case "PULL_LATEST_IMAGE":
            pullLatestPhoneImageToClipboard()
        case "HANDOFF_URL_TO_PHONE":
            handoffMacUrlToPhone()
        case "SELECT_ALL":
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                _ = self?.sendDaemonCommandSync("SELECT_ALL")
            }
        case "UNDO":
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                _ = self?.sendDaemonCommandSync("UNDO")
            }
        case "REDO":
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                _ = self?.sendDaemonCommandSync("REDO")
            }
        case "PASTE":
            let pb = NSPasteboard.general
            let str = pb.string(forType: .string) ?? ""
            if str.isEmpty, let pngData = extractPasteboardImagePNGData() {
                pasteImageToPhone(pngData: pngData)
                return
            }
            guard !str.isEmpty else { return }
            lastSyncedPhoneClipboard = str
            let b64 = str.data(using: .utf8)?.base64EncodedString() ?? ""
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                _ = self?.sendDaemonCommandSync("PASTE_CLIP:\(b64)")
            }
        case "COPY", "CUT":
            let cmd = (action == "CUT") ? "CUT_CLIP" : "COPY_CLIP"
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                guard let self = self, let resp = self.sendDaemonCommandSync(cmd),
                      resp.hasPrefix("CLIP_DATA:") else { return }
                let b64 = String(resp.dropFirst("CLIP_DATA:".count))
                guard !b64.isEmpty, let data = Data(base64Encoded: b64),
                      let text = String(data: data, encoding: .utf8), !text.isEmpty else { return }
                DispatchQueue.main.async {
                    self.lastSyncedPhoneClipboard = text
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(text, forType: .string)
                }
            }
        default:
            break
        }
    }

    private func handleFilesDropped(_ urls: [URL]) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            for fileURL in urls {
                let fileName = fileURL.lastPathComponent
                guard !fileName.isEmpty else { continue }
                DispatchQueue.main.async {
                    self.statusLabel.stringValue = self.tr("Đang gửi: \(fileName)...", "Sending: \(fileName)...")
                }
                let ok = self.streamFileToPhoneDownload(fileURL: fileURL)
                DispatchQueue.main.async {
                    if ok {
                        self.statusLabel.stringValue = self.tr("Đã lưu Download: \(fileName)", "Saved to Download: \(fileName)")
                    } else {
                        self.statusLabel.stringValue = self.tr("Lỗi gửi file: \(fileName)", "Failed to send: \(fileName)")
                    }
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
                self?.updateToggleUI()
            }
        }
    }

    private func streamFileToPhoneDownload(fileURL: URL) -> Bool {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: fileURL.path, isDirectory: &isDir) else { return false }

        // If a directory is dropped and USB-C is connected, adb push handles recursive directories automatically
        if isDir.boolValue {
            if let serial = detectPhysicalUSBCableSerial() {
                activeSerial = serial
                let dest = "/sdcard/Download/\(fileURL.lastPathComponent)"
                let out = runADB(["push", fileURL.path, dest])
                return !out.lowercased().contains("error:")
            }
            return false
        }

        guard let attr = try? FileManager.default.attributesOfItem(atPath: fileURL.path),
              let fileSizeNum = attr[.size] as? NSNumber else { return false }
        let fileSize = fileSizeNum.int64Value
        let nameBytes = Array(fileURL.lastPathComponent.utf8)

        for host in daemonTargetHosts() {
            let fd = connectTCPSocket(host: host, port: 7240, timeoutSec: 3)
            if fd >= 0 {
                defer { close(fd) }
                guard let authHdr = SamportCrypto.shared.buildTcpAuthPreamble(innerMagic: "FILE") else { continue }
                var hdr = authHdr
                var nameLenBE = UInt32(nameBytes.count).bigEndian
                withUnsafeBytes(of: &nameLenBE) { hdr.append(contentsOf: $0) }
                hdr.append(contentsOf: nameBytes)
                var sizeBE = UInt64(bitPattern: fileSize).bigEndian
                withUnsafeBytes(of: &sizeBE) { hdr.append(contentsOf: $0) }

                guard sendAll(fd: fd, bytes: hdr) else { continue }
                guard let fh = try? FileHandle(forReadingFrom: fileURL) else { continue }
                defer { try? fh.close() }

                var sentAll = true
                while true {
                    let keepGoing = autoreleasepool { () -> Bool in
                        let chunk = fh.readData(ofLength: 65536)
                        if chunk.isEmpty { return false }
                        if !sendAll(fd: fd, bytes: Array(chunk)) {
                            sentAll = false
                            return false
                        }
                        return true
                    }
                    if !keepGoing { break }
                }
                if !sentAll { continue }

                var tv = timeval(tv_sec: 5, tv_usec: 0)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var respBuf = [UInt8](repeating: 0, count: 1024)
                let n = recv(fd, &respBuf, respBuf.count, 0)
                if n > 0, let s = String(bytes: respBuf[0..<n], encoding: .utf8), s.hasPrefix("OK:") {
                    return true
                }
            }
        }

        // Fallback via USB ADB push if connected via cable
        if let serial = detectPhysicalUSBCableSerial() {
            activeSerial = serial
            let dest = "/sdcard/Download/\(fileURL.lastPathComponent)"
            let out = runADB(["push", fileURL.path, dest])
            _ = runADB(["shell", "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d \"file://\(dest)\""])
            return !out.lowercased().contains("error:")
        }
        return false
    }

    private func sendDeXRightClick(x: Int, y: Int) {
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            if let resp = self.sendDaemonCommandSync("RIGHT_CLICK:\(x):\(y)"), resp.hasPrefix("OK:") {
                return
            }
            self.sendDeXKeyEvent(4)
        }
    }

    private func sendDeXKeyEvent(_ keyCode: Int) {
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            if let resp = self.sendDaemonCommandSync("KEYEVENT:\(keyCode)"), resp.hasPrefix("OK:") {
                return
            }
            let out = self.runADB(["shell", "cmd", "display", "get-displays", "-i"])
            let nums = out.components(separatedBy: CharacterSet.decimalDigits.inverted)
                .compactMap { Int($0) }
                .filter { $0 > 0 }
            let dexId = nums.max() ?? 0
            if dexId > 0 {
                _ = self.runADB(["shell", "input", "-d", "\(dexId)", "keyevent", "\(keyCode)"])
            } else {
                _ = self.runADB(["shell", "input", "keyevent", "\(keyCode)"])
            }
        }
    }

    func windowDidResignKey(_ notification: Notification) {
        if let win = notification.object as? NSWindow, win == dexWindow, wfdSession != nil {
            // Auto-sync phone clipboard to Mac when user switches from DeX window to any macOS app
            DispatchQueue.global(qos: .utility).async { [weak self] in
                guard let self = self, let resp = self.sendDaemonCommandSync("GET_CLIP"),
                      resp.hasPrefix("CLIP_DATA:") else { return }
                let b64 = String(resp.dropFirst("CLIP_DATA:".count))
                guard !b64.isEmpty, let data = Data(base64Encoded: b64),
                      let text = String(data: data, encoding: .utf8),
                      !text.isEmpty, text != self.lastSyncedPhoneClipboard else { return }
                DispatchQueue.main.async {
                    self.lastSyncedPhoneClipboard = text
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(text, forType: .string)
                }
            }
        }
    }

    func windowWillClose(_ notification: Notification) {
        if let closedWin = notification.object as? NSWindow, closedWin == dexWindow {
            userInitiatedStop = true
            isConnecting = false
            connectGeneration += 1
            connectProgressText = ""
            dexWindow = nil
            dexView = nil
            titlebarFoldPillView = nil
            titlebarFoldCoverBgView = nil
            titlebarFoldInnerBgView = nil
            titlebarFoldCoverLabel = nil
            titlebarFoldInnerLabel = nil
            let s = wfdSession
            wfdSession = nil
            s?.stop()
            if let ip = getActiveWifiIP(), !ip.isEmpty {
                sendUDPToPhoneAPK(phoneIP: ip, message: "MAC_REQUEST_STOP")
            }
            updateToggleUI()
            showControlWindowAfterRemoteEnded()
        }
    }

    // MARK: - Samport Continuity Suite (Menu Bar Extra, Auto-OTP, Screenshot/Image Clipboard, Calls, Media & Web Handoff)

    private func sfSymbol(_ name: String) -> NSImage? {
        let img = NSImage(systemSymbolName: name, accessibilityDescription: nil)
        img?.isTemplate = true
        return img
    }

    func buildMenuBarStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.image = sfSymbol("iphone")
        item.button?.imagePosition = .imageLeading
        item.button?.title = " Samport"
        item.button?.font = NSFont.systemFont(ofSize: 12.5, weight: .semibold)
        self.statusItem = item
        rebuildMenuBarMenu()
    }

    func menuWillOpen(_ menu: NSMenu) {
        // Refresh battery/DND/media immediately when user clicks the Menu Bar icon
        lastContinuityPollTime = ProcessInfo.processInfo.systemUptime
        pollContinuityState()
    }

    func rebuildMenuBarMenu() {
        guard let item = statusItem else { return }
        let dev = phoneDeviceName
        let resSpec = dexResolutionSpec()
        let curRes = dexResolutionPreference
        let menu = NSMenu(title: "Samport")
        menu.delegate = self

        let header = NSMenuItem(title: tr("\(dev) • Chưa kết nối", "\(dev) • Disconnected"), action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)
        self.menuHeaderItem = header

        let showWinItem = NSMenuItem(title: tr("Mở Samport", "Open Samport"), action: #selector(menuShowControlPanelClicked), keyEquivalent: "")
        showWinItem.image = sfSymbol("macwindow")
        showWinItem.target = self
        menu.addItem(showWinItem)

        menu.addItem(NSMenuItem.separator())

        let connectItem = NSMenuItem(title: tr("Kết nối", "Connect"), action: #selector(menuToggleConnectClicked), keyEquivalent: "")
        connectItem.image = sfSymbol("bolt.horizontal.circle")
        connectItem.target = self
        menu.addItem(connectItem)
        self.menuConnectItem = connectItem

        menu.addItem(NSMenuItem.separator())

        // Minimalist Continuity Submenu (keeps top-level Menu Bar calm & compact while preserving all shortcuts & tools)
        let toolsParent = NSMenuItem(title: tr("Tiện ích", "Continuity"), action: nil, keyEquivalent: "")
        toolsParent.image = sfSymbol("square.grid.2x2")
        let toolsSub = NSMenu(title: "Continuity")

        let screenshotItem = NSMenuItem(title: tr("Chụp màn hình vào Clipboard", "Capture Screenshot to Clipboard"), action: #selector(menuCaptureScreenshotClicked), keyEquivalent: "S")
        screenshotItem.keyEquivalentModifierMask = [.command, .shift]
        screenshotItem.image = sfSymbol("camera")
        screenshotItem.target = self
        toolsSub.addItem(screenshotItem)

        let pullImgItem = NSMenuItem(title: tr("Lấy ảnh mới nhất vào Clipboard", "Pull Latest Photo to Clipboard"), action: #selector(menuPullLatestImageClicked), keyEquivalent: "C")
        pullImgItem.keyEquivalentModifierMask = [.command, .shift]
        pullImgItem.image = sfSymbol("photo")
        pullImgItem.target = self
        toolsSub.addItem(pullImgItem)

        let pasteImgItem = NSMenuItem(title: tr("Gửi ảnh Clipboard sang điện thoại", "Send Clipboard Image to Phone"), action: #selector(menuSendClipboardImageClicked), keyEquivalent: "")
        pasteImgItem.image = sfSymbol("square.and.arrow.up")
        pasteImgItem.target = self
        toolsSub.addItem(pasteImgItem)

        toolsSub.addItem(NSMenuItem.separator())

        let handoffToPhoneItem = NSMenuItem(title: tr("Mở Tab trình duyệt trên điện thoại", "Open Browser Tab on Phone"), action: #selector(menuHandoffUrlToPhoneClicked), keyEquivalent: "U")
        handoffToPhoneItem.keyEquivalentModifierMask = [.command, .shift]
        handoffToPhoneItem.image = sfSymbol("safari")
        handoffToPhoneItem.target = self
        toolsSub.addItem(handoffToPhoneItem)

        let pullUrlItem = NSMenuItem(title: tr("Mở trang web từ điện thoại lên Mac", "Open Phone Web Page on Mac"), action: #selector(menuPullBrowserUrlFromPhoneClicked), keyEquivalent: "")
        pullUrlItem.image = sfSymbol("arrow.up.forward.app")
        pullUrlItem.target = self
        toolsSub.addItem(pullUrlItem)

        toolsSub.addItem(NSMenuItem.separator())

        let nowPlaying = NSMenuItem(title: tr("Điều khiển Nhạc", "Media Controls"), action: nil, keyEquivalent: "")
        nowPlaying.image = sfSymbol("music.note")
        nowPlaying.isEnabled = false
        toolsSub.addItem(nowPlaying)
        self.menuNowPlayingItem = nowPlaying

        let playPauseItem = NSMenuItem(title: tr("Phát / Tạm dừng", "Play / Pause"), action: #selector(menuMediaPlayPauseClicked), keyEquivalent: "")
        playPauseItem.image = sfSymbol("playpause.fill")
        playPauseItem.target = self
        toolsSub.addItem(playPauseItem)

        let nextTrackItem = NSMenuItem(title: tr("Bài tiếp theo", "Next Track"), action: #selector(menuMediaNextClicked), keyEquivalent: "")
        nextTrackItem.image = sfSymbol("forward.end.fill")
        nextTrackItem.target = self
        toolsSub.addItem(nextTrackItem)

        let prevTrackItem = NSMenuItem(title: tr("Bài trước đó", "Previous Track"), action: #selector(menuMediaPrevClicked), keyEquivalent: "")
        prevTrackItem.image = sfSymbol("backward.end.fill")
        prevTrackItem.target = self
        toolsSub.addItem(prevTrackItem)

        toolsSub.addItem(NSMenuItem.separator())

        let dndItem = NSMenuItem(title: tr("Không làm phiền (DND)", "Do Not Disturb"), action: #selector(menuToggleDndClicked), keyEquivalent: "")
        dndItem.image = sfSymbol("moon.fill")
        dndItem.target = self
        toolsSub.addItem(dndItem)
        self.menuDndItem = dndItem

        let hotspotItem = NSMenuItem(title: tr("Điểm phát sóng 5G", "5G Hotspot"), action: #selector(menuToggleHotspotClicked), keyEquivalent: "")
        hotspotItem.image = sfSymbol("personalhotspot")
        hotspotItem.target = self
        toolsSub.addItem(hotspotItem)
        self.menuHotspotItem = hotspotItem

        let ringItem = NSMenuItem(title: tr("Đổ chuông tìm điện thoại", "Ring Phone"), action: #selector(menuRingPhoneClicked), keyEquivalent: "")
        ringItem.image = sfSymbol("bell")
        ringItem.target = self
        toolsSub.addItem(ringItem)

        let wakeItem = NSMenuItem(title: tr("Đánh thức màn hình điện thoại", "Wake Phone Screen"), action: #selector(menuWakePhoneClicked), keyEquivalent: "")
        wakeItem.image = sfSymbol("sun.max")
        wakeItem.target = self
        toolsSub.addItem(wakeItem)

        let proxItem = NSMenuItem(title: tr("Tự động khóa Mac khi đi xa", "Auto-Lock Mac When Away"), action: #selector(menuToggleProximityLockClicked), keyEquivalent: "")
        proxItem.image = sfSymbol("lock.fill")
        proxItem.target = self
        toolsSub.addItem(proxItem)
        self.menuProximityLockItem = proxItem

        toolsParent.submenu = toolsSub
        menu.addItem(toolsParent)

        // Preferences Submenu (DeX Resolution defaulting to Auto + Language)
        let prefsParent = NSMenuItem(title: tr("Tùy chọn", "Preferences"), action: nil, keyEquivalent: "")
        prefsParent.image = sfSymbol("slider.horizontal.3")
        let prefsSub = NSMenu(title: "Preferences")

        let resBadge = (curRes == "auto") ? tr("Tự động • \(resSpec.shortLabel)", "Auto • \(resSpec.shortLabel)") : resSpec.shortLabel
        let resParent = NSMenuItem(title: tr("Độ phân giải DeX (\(resBadge))", "DeX Resolution (\(resBadge))"), action: nil, keyEquivalent: "")
        resParent.image = sfSymbol("aspectratio")
        let resSub = NSMenu(title: "DeX Resolution")

        let itemResAuto = NSMenuItem(title: tr("Tự động theo màn hình Mac (\(resSpec.shortLabel))", "Automatic for Display (\(resSpec.shortLabel))"), action: #selector(menuSetResAutoClicked), keyEquivalent: "")
        itemResAuto.target = self
        itemResAuto.state = (curRes == "auto") ? .on : .off
        resSub.addItem(itemResAuto)
        resSub.addItem(NSMenuItem.separator())

        let item1080 = NSMenuItem(title: "1080p Full HD (1920×1080 • 60fps)", action: #selector(menuSetRes1080Clicked), keyEquivalent: "")
        item1080.target = self
        item1080.state = (curRes == "1080p") ? .on : .off
        resSub.addItem(item1080)

        let item1440 = NSMenuItem(title: "1440p QHD (2560×1440 • 60fps)", action: #selector(menuSetRes1440Clicked), keyEquivalent: "")
        item1440.target = self
        item1440.state = (curRes == "1440p") ? .on : .off
        resSub.addItem(item1440)

        let item4K = NSMenuItem(title: "4K UHD (3840×2160 • 30fps)", action: #selector(menuSetRes4KClicked), keyEquivalent: "")
        item4K.target = self
        item4K.state = (curRes == "4k") ? .on : .off
        resSub.addItem(item4K)

        resParent.submenu = resSub
        prefsSub.addItem(resParent)

        let langParent = NSMenuItem(title: tr("Ngôn ngữ (Language)", "Language"), action: nil, keyEquivalent: "")
        langParent.image = sfSymbol("globe")
        let langSub = NSMenu(title: "Language")
        let pref = languagePreference
        let itemAuto = NSMenuItem(title: tr("Tự động (Auto)", "System Default"), action: #selector(menuSetLangAuto), keyEquivalent: "")
        itemAuto.target = self
        itemAuto.state = (pref == "auto") ? .on : .off
        langSub.addItem(itemAuto)

        let itemEn = NSMenuItem(title: "English", action: #selector(menuSetLangEn), keyEquivalent: "")
        itemEn.target = self
        itemEn.state = (pref == "en") ? .on : .off
        langSub.addItem(itemEn)

        let itemVi = NSMenuItem(title: "Tiếng Việt", action: #selector(menuSetLangVi), keyEquivalent: "")
        itemVi.target = self
        itemVi.state = (pref == "vi") ? .on : .off
        langSub.addItem(itemVi)

        langParent.submenu = langSub
        prefsSub.addItem(langParent)

        prefsSub.addItem(NSMenuItem.separator())

        let openLogsItem = NSMenuItem(title: tr("Mở nhật ký thao tác (Mac Logs)", "Open Action Logs (Mac)"), action: #selector(menuOpenLogsClicked), keyEquivalent: "")
        openLogsItem.image = sfSymbol("doc.text")
        openLogsItem.target = self
        prefsSub.addItem(openLogsItem)

        let pullPhoneLogsItem = NSMenuItem(title: tr("Xuất nhật ký điện thoại (Phone Logs)", "Pull Phone Logs"), action: #selector(menuPullPhoneLogsClicked), keyEquivalent: "")
        pullPhoneLogsItem.image = sfSymbol("iphone.and.arrow.forward")
        pullPhoneLogsItem.target = self
        prefsSub.addItem(pullPhoneLogsItem)

        prefsParent.submenu = prefsSub
        menu.addItem(prefsParent)

        menu.addItem(NSMenuItem.separator())

        let quitItem = NSMenuItem(title: tr("Thoát Samport", "Quit Samport"), action: #selector(menuQuitClicked), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        item.menu = menu
        updateMenuBarUI()
    }

    @objc func menuSetResAutoClicked() { applyDeXResolution("auto") }
    @objc func menuSetRes1080Clicked() { applyDeXResolution("1080p") }
    @objc func menuSetRes1440Clicked() { applyDeXResolution("1440p") }
    @objc func menuSetRes4KClicked() { applyDeXResolution("4k") }

    @objc func menuSetLangAuto() { applyLanguagePreference("auto") }
    @objc func menuSetLangEn() { applyLanguagePreference("en") }
    @objc func menuSetLangVi() { applyLanguagePreference("vi") }

    private func applyLanguagePreference(_ pref: String) {
        languagePreference = pref
        rebuildMenuBarMenu()
        updateToggleUI()
        setupNativeNotifications()
    }

    func updateMenuBarUI() {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            let dev = self.phoneDeviceName
            let modeName = (self.phonePreferredMode == 0) ? "Mirror" : "DeX"
            if self.phoneBatteryPercent >= 0 {
                let symName = self.phoneIsCharging ? "bolt.fill" : "iphone"
                self.statusItem?.button?.image = self.sfSymbol(symName)
                self.statusItem?.button?.title = " \(self.phoneBatteryPercent)%"
                let chargeText = self.phoneIsCharging ? self.tr(" (Đang sạc)", " (Charging)") : ""
                let readyBadge = self.phoneRemoteReady ? self.tr(" • Sẵn sàng (\(modeName))", " • Ready (\(modeName))") : ""
                let dndBadge = self.phoneDndActive ? " • DND" : ""
                let battWord = self.tr("Pin", "Battery")
                self.menuHeaderItem?.title = "\(dev) • \(battWord) \(self.phoneBatteryPercent)%\(chargeText)\(readyBadge)\(dndBadge)"
            } else {
                self.statusItem?.button?.image = self.sfSymbol("iphone")
                self.statusItem?.button?.title = " Samport"
                self.menuHeaderItem?.title = self.tr("\(dev) • Chưa kết nối", "\(dev) • Disconnected")
            }

            if !self.phoneMediaTitle.isEmpty {
                let artistSuffix = self.phoneMediaArtist.isEmpty ? "" : " — \(self.phoneMediaArtist)"
                self.menuNowPlayingItem?.title = "\(self.phoneMediaTitle)\(artistSuffix)"
            } else {
                self.menuNowPlayingItem?.title = self.tr("Điều khiển Nhạc trên \(dev)", "Media Controls (\(dev))")
            }

            if let s = self.wfdSession {
                let activeMode = (s.wfdMode == 0) ? "Mirror" : "DeX"
                self.menuConnectItem?.title = self.tr("Ngắt kết nối (\(activeMode))", "Disconnect (\(activeMode))")
                self.menuConnectItem?.state = .on
            } else if self.phoneRemoteReady {
                self.menuConnectItem?.title = self.tr("Kết nối (\(modeName))", "Connect (\(modeName))")
                self.menuConnectItem?.state = .off
            } else {
                self.menuConnectItem?.title = self.tr("Kết nối", "Connect")
                self.menuConnectItem?.state = .off
            }
            self.menuHotspotItem?.state = self.phoneHotspotActive ? .on : .off
            self.menuDndItem?.state = self.phoneDndActive ? .on : .off
            self.menuProximityLockItem?.state = self.proximityAutoLockEnabled ? .on : .off
        }
    }

    @objc func menuShowControlPanelClicked() {
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func menuToggleConnectClicked() {
        toggleDeXClicked()
    }

    @objc func menuOpenLogsClicked() {
        SamportLogger.shared.log("LOGS", "User opened Mac action log file")
        let url = SamportLogger.shared.logFileURL
        if !FileManager.default.fileExists(atPath: url.path) {
            SamportLogger.shared.log("LOGS", "Initialized log file")
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            NSWorkspace.shared.open(url)
        }
    }

    @objc func menuPullPhoneLogsClicked() {
        SamportLogger.shared.log("LOGS", "User requested phone action logs (GLOG)")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            var pulled: Data? = nil
            for host in self.daemonTargetHosts() {
                let fd = connectTCPSocket(host: host, port: 7240, timeoutSec: 3)
                if fd >= 0 {
                    defer { close(fd) }
                    var tv = timeval(tv_sec: 4, tv_usec: 0)
                    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                    guard let authHdr = SamportCrypto.shared.buildTcpAuthPreamble(innerMagic: "GLOG"),
                          sendAll(fd: fd, bytes: authHdr) else { continue }
                    guard let magic = recvExact(fd: fd, count: 4, retryOnTimeout: false, isRunning: { true }),
                          String(bytes: magic, encoding: .utf8) == "OKLG" else { continue }
                    guard let lenBytes = recvExact(fd: fd, count: 4, retryOnTimeout: false, isRunning: { true }) else { continue }
                    let length = (Int(lenBytes[0]) << 24) | (Int(lenBytes[1]) << 16) | (Int(lenBytes[2]) << 8) | Int(lenBytes[3])
                    if length > 0 && length <= 2 * 1024 * 1024,
                       let body = recvExact(fd: fd, count: length, retryOnTimeout: false, isRunning: { true }) {
                        pulled = Data(body)
                        break
                    } else if length == 0 {
                        pulled = Data()
                        break
                    }
                }
            }
            DispatchQueue.main.async {
                if let data = pulled {
                    let dir = SamportLogger.shared.logDirectoryURL
                    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                    let outURL = SamportLogger.shared.phoneLogFileURL
                    try? data.write(to: outURL, options: .atomic)
                    SamportLogger.shared.log("LOGS", "Pulled phone log (\(data.count) bytes) -> \(outURL.path)")
                    NSWorkspace.shared.open(outURL)
                } else {
                    self.showFloatingToastBanner(
                        title: self.tr("Không thể tải nhật ký điện thoại", "Failed to Pull Phone Logs"),
                        subtitle: self.tr("Kiểm tra kết nối USB hoặc Wi-Fi với điện thoại", "Check USB or Wi-Fi connection to phone"),
                        body: "",
                        isOTP: false
                    )
                }
            }
        }
    }

    @objc func menuMediaPlayPauseClicked() {
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            _ = self?.sendDaemonCommandSync("MEDIA_CTRL:PLAY_PAUSE")
            self?.pollContinuityState()
        }
    }

    @objc func menuMediaNextClicked() {
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            _ = self?.sendDaemonCommandSync("MEDIA_CTRL:NEXT")
            self?.pollContinuityState()
        }
    }

    @objc func menuMediaPrevClicked() {
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            _ = self?.sendDaemonCommandSync("MEDIA_CTRL:PREV")
            self?.pollContinuityState()
        }
    }

    @objc func menuCaptureScreenshotClicked() {
        capturePhoneScreenshotToClipboard()
    }

    @objc func menuPullLatestImageClicked() {
        pullLatestPhoneImageToClipboard()
    }

    @objc func menuSendClipboardImageClicked() {
        guard let pngData = extractPasteboardImagePNGData() else {
            showFloatingToastBanner(
                title: tr("Clipboard Mac chưa có ảnh", "No Image in Mac Clipboard"),
                subtitle: tr("Hãy copy một ảnh (⌘C) trên Mac trước", "Copy an image on Mac first"),
                body: "",
                isOTP: false
            )
            return
        }
        pasteImageToPhone(pngData: pngData)
    }

    @objc func menuHandoffUrlToPhoneClicked() {
        handoffMacUrlToPhone()
    }

    @objc func menuPullBrowserUrlFromPhoneClicked() {
        pullBrowserUrlFromPhone()
    }

    @objc func menuToggleHotspotClicked() {
        let nextVal = phoneHotspotActive ? "0" : "1"
        let wantOn = !phoneHotspotActive
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            let resp = self.sendDaemonCommandSync("TOGGLE_HOTSPOT:\(nextVal)") ?? ""
            let ok = resp.hasPrefix("OK:")
            let dev = self.phoneDeviceName
            DispatchQueue.main.async {
                if ok {
                    self.phoneHotspotActive = wantOn
                    self.updateMenuBarUI()
                    self.showFloatingToastBanner(
                        title: wantOn
                            ? self.tr("Đã bật Điểm phát sóng 5G trên \(dev)", "5G Hotspot Enabled on \(dev)")
                            : self.tr("Đã tắt Điểm phát sóng 5G trên \(dev)", "5G Hotspot Disabled on \(dev)"),
                        subtitle: "Samport Instant Hotspot",
                        body: "",
                        isOTP: false
                    )
                } else {
                    self.showFloatingToastBanner(
                        title: self.tr("Không thể kết nối tới \(dev)", "Cannot Reach \(dev)"),
                        subtitle: self.tr("Kiểm tra kết nối USB hoặc Wi-Fi", "Check USB or Wi-Fi connection"),
                        body: "",
                        isOTP: false
                    )
                }
            }
        }
    }

    @objc func menuToggleDndClicked() {
        let nextVal = phoneDndActive ? "0" : "1"
        let wantOn = !phoneDndActive
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            let resp = self.sendDaemonCommandSync("SET_DND:\(nextVal)") ?? ""
            let ok = resp.hasPrefix("OK:")
            let dev = self.phoneDeviceName
            DispatchQueue.main.async {
                if ok {
                    self.phoneDndActive = wantOn
                    self.updateMenuBarUI()
                    self.showFloatingToastBanner(
                        title: wantOn
                            ? self.tr("Đã bật Không làm phiền (DND) trên \(dev)", "Do Not Disturb Enabled on \(dev)")
                            : self.tr("Đã tắt Không làm phiền (DND) trên \(dev)", "Do Not Disturb Disabled on \(dev)"),
                        subtitle: "Samport Focus Sync",
                        body: "",
                        isOTP: false
                    )
                } else {
                    self.showFloatingToastBanner(
                        title: self.tr("Không thể kết nối tới \(dev)", "Cannot Reach \(dev)"),
                        subtitle: self.tr("Kiểm tra kết nối USB hoặc Wi-Fi", "Check USB or Wi-Fi connection"),
                        body: "",
                        isOTP: false
                    )
                }
            }
        }
    }

    @objc func menuWakePhoneClicked() {
        SamportLogger.shared.log("POWER", "User clicked Wake Phone Screen on Mac")
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            _ = self?.sendDaemonCommandSync("WAKE_PHONE")
        }
    }

    @objc func menuRingPhoneClicked() {
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            let resp = self.sendDaemonCommandSync("RING_PHONE:AUTO") ?? ""
            let dev = self.phoneDeviceName
            DispatchQueue.main.async {
                guard resp.hasPrefix("OK:") else {
                    self.showFloatingToastBanner(
                        title: self.tr("Không thể kết nối tới \(dev)", "Cannot Reach \(dev)"),
                        subtitle: self.tr("Kiểm tra kết nối USB hoặc Wi-Fi", "Check USB or Wi-Fi connection"),
                        body: "",
                        isOTP: false
                    )
                    return
                }
                let ringing = resp.contains("OK:RING:1") || resp.contains("RINGING")
                self.showFloatingToastBanner(
                    title: ringing
                        ? self.tr("Đang đổ chuông \(dev) ở âm lượng tối đa", "Ringing \(dev) at Max Volume")
                        : self.tr("Đã tắt chuông tìm điện thoại", "Stopped Ringing \(dev)"),
                    subtitle: self.tr("Nhấn lại mục này để tắt chuông sớm", "Click again to stop ringing early"),
                    body: "",
                    isOTP: false
                )
            }
        }
    }

    @objc func menuToggleProximityLockClicked() {
        proximityAutoLockEnabled.toggle()
        didTriggerProximityLock = false
        if proximityAutoLockEnabled {
            // Reset grace timer so enabling Proximity Auto-Lock while phone was briefly offline doesn't lock Mac immediately
            lastPhoneSeenTimestamp = ProcessInfo.processInfo.systemUptime
        }
        updateMenuBarUI()
        let dev = phoneDeviceName
        showFloatingToastBanner(
            title: proximityAutoLockEnabled
                ? tr("Đã bật Tự động khóa Mac khi cầm \(dev) đi xa", "Proximity Auto-Lock Enabled")
                : tr("Đã tắt Tự động khóa Mac", "Proximity Auto-Lock Disabled"),
            subtitle: proximityAutoLockEnabled
                ? tr("Mac sẽ tự khóa màn hình sau 30 giây mất kết nối với \(dev)", "Mac will lock 30s after \(dev) disconnects")
                : "",
            body: "",
            isOTP: false
        )
    }

    @objc func menuQuitClicked() {
        NSApplication.shared.terminate(nil)
    }

    // MARK: - Live Continuity Telemetry Polling & Notification / OTP / Call / URL Handoff

    func pollContinuityState() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self = self else { return }
            if self.wfdSession == nil, let usbSerial = self.detectPhysicalUSBCableSerial() {
                self.setActiveSerial(usbSerial)
                self.stateSyncLock.lock()
                let needForward = (self.usbForwardedSerial != usbSerial)
                self.stateSyncLock.unlock()
                if needForward {
                    _ = self.runADB(["forward", "tcp:7240", "tcp:7240"], serial: usbSerial, ignoreDefaultSerial: true)
                    self.stateSyncLock.lock()
                    self.usbForwardedSerial = usbSerial
                    self.stateSyncLock.unlock()
                }
            }

            let now = ProcessInfo.processInfo.systemUptime
            let rawResp = self.sendDaemonCommandSync("GET_CONTINUITY_STATE")
            if (rawResp == "ERR:UNKNOWN" || rawResp == "ERR:UNKNOWN_CMD"), let serial = self.getActiveSerial(), !serial.isEmpty {
                self.provisionPhoneAppAndDaemon(launchOnPhone: false)
                return
            }
            guard let resp = rawResp,
                  resp.hasPrefix("STATE:") else {
                DispatchQueue.main.async {
                    if self.lastPhoneSeenTimestamp > 0 && (now - self.lastPhoneSeenTimestamp) > 10.0 {
                        self.phoneBatteryPercent = -1
                        if self.wfdSession == nil {
                            self.phoneDaemonAlive = false
                            self.phoneRemoteReady = false
                            self.phoneApkReachable = false
                        }
                        self.updateToggleUI()
                    }
                    if self.proximityAutoLockEnabled && self.hasEverConnectedPhone &&
                        !self.didTriggerProximityLock && self.lastPhoneSeenTimestamp > 0 &&
                        (now - self.lastPhoneSeenTimestamp) > 30.0 {
                        self.didTriggerProximityLock = true
                        self.lockMacScreenNow()
                    }
                }
                return
            }

            let body = String(resp.dropFirst("STATE:".count))
            let parts = body.components(separatedBy: ":")
            guard parts.count >= 8 else { return }

            let batt = Int(parts[0]) ?? -1
            let charging = (parts[1] == "1")
            let dnd = (parts[2] == "1")
            let hotspot = (parts[3] == "1")
            let callSt = Int(parts[4]) ?? 0
            let caller = self.decodeBase64UTF8(parts[5])
            let mTitle = self.decodeBase64UTF8(parts[6])
            let mArtist = self.decodeBase64UTF8(parts[7])
            let pendingNotifB64 = (parts.count >= 10) ? parts[9] : ""
            let pendingHandoffB64 = (parts.count >= 11) ? parts[10] : ""
            let devNameDecoded = (parts.count >= 12) ? self.decodeBase64UTF8(parts[11]).trimmingCharacters(in: .whitespacesAndNewlines) : ""
            let foldableProvided = (parts.count >= 13)
            let foldableVal = foldableProvided ? (parts[12] == "1") : false
            let readyProvided = (parts.count >= 14)
            let readyVal = readyProvided ? (parts[13] == "1") : false
            let prefModeProvided = (parts.count >= 15)
            let prefModeVal = prefModeProvided ? ((parts[14] == "0") ? 0 : 2) : 2
            var livePanelSize: NSSize? = nil
            if parts.count >= 16 {
                let dimParts = parts[15].components(separatedBy: "x")
                if dimParts.count == 2,
                   let pw = Double(dimParts[0]), let ph = Double(dimParts[1]),
                   pw >= 320 && ph >= 320 {
                    livePanelSize = NSSize(width: pw, height: ph)
                }
            }

            // Mutate all UI/Continuity properties strictly on the Main Thread (eliminates Swift String/Bool data races)
            DispatchQueue.main.async {
                self.lastPhoneSeenTimestamp = now
                self.hasEverConnectedPhone = true
                self.didTriggerProximityLock = false
                self.phoneDaemonAlive = true

                var profileChanged = false
                if !devNameDecoded.isEmpty && devNameDecoded != self.phoneDeviceName {
                    self.phoneDeviceName = devNameDecoded
                    profileChanged = true
                }
                if foldableProvided && foldableVal != self.phoneIsFoldable {
                    self.phoneIsFoldable = foldableVal
                    profileChanged = true
                }
                let nextReady = readyProvided ? readyVal : self.phoneRemoteReady
                let nextMode = prefModeProvided ? prefModeVal : self.phonePreferredMode
                let readyOrModeChanged = (nextReady != self.phoneRemoteReady || nextMode != self.phonePreferredMode)
                self.phoneRemoteReady = nextReady
                self.phonePreferredMode = nextMode
                if self.wfdSession == nil {
                    self.selectedWfdMode = nextMode
                }

                self.phoneBatteryPercent = batt
                self.phoneIsCharging = charging
                self.phoneDndActive = dnd
                self.phoneHotspotActive = hotspot
                self.phoneMediaTitle = mTitle
                self.phoneMediaArtist = mArtist

                // Auto-resize active Phone Mirror window when phone physically folds, unfolds, or rotates
                if let newPanel = livePanelSize,
                   self.wfdSession?.wfdMode == 0,
                   let v = self.dexView, v.isPhoneMirrorMode,
                   let win = self.dexWindow,
                   (abs(self.phoneLogicalSize.width - newPanel.width) > 20 || abs(self.phoneLogicalSize.height - newPanel.height) > 20) {
                    self.phoneLogicalSize = newPanel
                    if self.phoneIsFoldable {
                        let isSquareOrWideInner = min(newPanel.width, newPanel.height) >= 1600
                        if isSquareOrWideInner != self.selectedFoldInnerScreen {
                            self.selectedFoldInnerScreen = isSquareOrWideInner
                            self.updateToggleUI()
                        }
                    }
                    v.phoneDisplayWidth = newPanel.width
                    v.phoneDisplayHeight = newPanel.height
                    v.needsLayout = true
                    v.layoutSubtreeIfNeeded()
                    let ideal = self.phoneMirrorWindowSize(for: newPanel)
                    let curFrame = win.frame
                    win.setContentSize(ideal)
                    let newFrame = win.frame
                    win.setFrameOrigin(NSPoint(
                        x: curFrame.midX - (newFrame.width / 2.0),
                        y: curFrame.midY - (newFrame.height / 2.0)
                    ))
                }

                if profileChanged {
                    self.rebuildMenuBarMenu()
                    self.updateToggleUI()
                    self.setupNativeNotifications()
                } else if readyOrModeChanged {
                    self.updateToggleUI()
                } else {
                    self.updateMenuBarUI()
                }

                if !pendingNotifB64.isEmpty {
                    let notifPayload = self.decodeBase64UTF8(pendingNotifB64)
                    if !notifPayload.isEmpty {
                        self.processIncomingPhoneNotification(payload: notifPayload)
                    }
                }
                if !pendingHandoffB64.isEmpty {
                    self.processIncomingHandoffUrl(b64Url: pendingHandoffB64)
                }

                let prevCall = self.lastPresentedCallState
                self.phoneCallState = callSt
                self.phoneCallerNumber = caller
                self.lastPresentedCallState = callSt
                if callSt == 1 && prevCall != 1 && !self.isPresentingCallAlert {
                    self.presentIncomingCallAlert(caller: caller)
                }
            }
        }
    }

    private func decodeBase64UTF8(_ b64: String) -> String {
        guard !b64.isEmpty, let data = Data(base64Encoded: b64) else { return "" }
        return String(data: data, encoding: .utf8) ?? ""
    }

    private func fetchPhoneAppIconPNGSync(pkg: String) -> Data? {
        guard !pkg.isEmpty else { return nil }
        iconCacheLock.lock()
        let cached = appIconPNGCache[pkg]
        iconCacheLock.unlock()
        if let c = cached { return c }

        let pkgBytes = Array(pkg.utf8)
        for host in daemonTargetHosts() {
            let fd = connectTCPSocket(host: host, port: 7240, timeoutSec: 1)
            if fd >= 0 {
                defer { close(fd) }
                var tv = timeval(tv_sec: 0, tv_usec: 350_000)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                guard let authHdr = SamportCrypto.shared.buildTcpAuthPreamble(innerMagic: "GICO") else { continue }
                var hdr = authHdr
                var pkgLenBE = UInt32(pkgBytes.count).bigEndian
                withUnsafeBytes(of: &pkgLenBE) { hdr.append(contentsOf: $0) }
                hdr.append(contentsOf: pkgBytes)
                guard sendAll(fd: fd, bytes: hdr) else { continue }
                guard let statusBytes = recvExact(fd: fd, count: 4, retryOnTimeout: false, isRunning: { true }),
                      String(bytes: statusBytes, encoding: .utf8) == "OKIM" else { continue }
                guard let lenBytes = recvExact(fd: fd, count: 4, retryOnTimeout: false, isRunning: { true }) else { continue }
                let length = (Int(lenBytes[0]) << 24) | (Int(lenBytes[1]) << 16) | (Int(lenBytes[2]) << 8) | Int(lenBytes[3])
                guard length > 32 && length <= 512 * 1024 else { continue }
                guard let pngBytes = recvExact(fd: fd, count: length, retryOnTimeout: false, isRunning: { true }) else { continue }
                return Data(pngBytes)
            }
        }
        return nil
    }

    private func processIncomingPhoneNotification(payload: String) {
        let parts = payload.components(separatedBy: ":")
        guard parts.count >= 3 else { return }
        let appLabel = decodeBase64UTF8(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
        let title = decodeBase64UTF8(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
        let text = decodeBase64UTF8(parts[2]).trimmingCharacters(in: .whitespacesAndNewlines)
        let pkg = (parts.count >= 5) ? decodeBase64UTF8(parts[4]).trimmingCharacters(in: .whitespacesAndNewlines) : ""

        let now = ProcessInfo.processInfo.systemUptime
        let dedupKey = "\(pkg)|\(appLabel)|\(title)|\(text)"
        if let prev = recentNotificationTimestamps[dedupKey], (now - prev) < 8.0 {
            return
        }
        recentNotificationTimestamps[dedupKey] = now
        if recentNotificationTimestamps.count > 48 {
            recentNotificationTimestamps = recentNotificationTimestamps.filter { (now - $0.value) < 15.0 }
        }

        // Exact iPhone Mirroring content structure inside macOS native Notification Center:
        // Title: Sender / Notification title
        // Subtitle: App Name • từ <DeviceName>
        // Body: Actual message text
        let dev = phoneDeviceName
        let displayTitle = !title.isEmpty ? title : (appLabel.isEmpty ? dev : appLabel)
        let sourceTag = tr("từ \(dev)", "from \(dev)")
        let displaySubtitle: String
        if !appLabel.isEmpty && appLabel.caseInsensitiveCompare(displayTitle) != .orderedSame {
            displaySubtitle = "\(appLabel) • \(sourceTag)"
        } else {
            displaySubtitle = sourceTag
        }

        let presentBanner: (Data?) -> Void = { [weak self] pngData in
            guard let self = self else { return }
            self.showFloatingToastBanner(
                title: displayTitle,
                subtitle: displaySubtitle,
                body: text,
                isOTP: false,
                appIconPNG: pngData,
                showPhoneBadge: true,
                packageName: pkg
            )
        }

        if !pkg.isEmpty {
            iconCacheLock.lock()
            let cached = appIconPNGCache[pkg]
            iconCacheLock.unlock()
            if let cached = cached {
                presentBanner(cached)
            } else {
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    let fetched = self?.fetchPhoneAppIconPNGSync(pkg: pkg)
                    if let self = self, let data = fetched {
                        self.iconCacheLock.lock()
                        if self.appIconPNGCache.count >= 80 {
                            self.appIconPNGCache.removeAll()
                        }
                        self.appIconPNGCache[pkg] = data
                        self.iconCacheLock.unlock()
                    }
                    DispatchQueue.main.async {
                        presentBanner(fetched)
                    }
                }
            }
        } else {
            presentBanner(nil)
        }
    }

    private func processIncomingHandoffUrl(b64Url: String) {
        let urlStr = decodeBase64UTF8(b64Url).trimmingCharacters(in: .whitespacesAndNewlines)
        // Strictly restrict handoff to http:// and https:// URLs only (blocks file://, smb://, custom URI schemes)
        guard SamportCrypto.isValidHttpUrl(urlStr), let url = URL(string: urlStr) else { return }
        let now = ProcessInfo.processInfo.systemUptime
        if urlStr == lastHandoffUrl && (now - lastHandoffTimestamp) < 4.0 {
            return
        }
        lastHandoffUrl = urlStr
        lastHandoffTimestamp = now

        NSWorkspace.shared.open(url)
        showFloatingToastBanner(
            title: tr("Đã mở liên kết", "Opened Link"),
            subtitle: tr("từ \(phoneDeviceName)", "from \(phoneDeviceName)"),
            body: urlStr,
            isOTP: false,
            showPhoneBadge: true
        )
    }

    private func presentIncomingCallAlert(caller: String) {
        guard !isPresentingCallAlert else { return }
        isPresentingCallAlert = true
        defer { isPresentingCallAlert = false }
        let displayCaller = caller.isEmpty ? tr("Số đang gọi đến", "Incoming Caller") : caller
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = tr("Cuộc gọi đến trên \(phoneDeviceName)", "Incoming Call on \(phoneDeviceName)")
        alert.informativeText = tr("Người gọi: \(displayCaller)\nBạn muốn xử lý cuộc gọi này như thế nào?", "Caller: \(displayCaller)\nHow would you like to handle this call?")
        alert.icon = appLogoImage()
        alert.addButton(withTitle: tr("Nghe máy (Loa ngoài)", "Answer (Speakerphone)"))
        alert.addButton(withTitle: tr("Từ chối cuộc gọi", "Reject Call"))
        alert.addButton(withTitle: tr("Từ chối & Nhắn SMS bận", "Reject & Send Busy SMS"))
        alert.addButton(withTitle: tr("Đóng", "Dismiss"))

        NSApp.activate(ignoringOtherApps: true)
        let response = alert.runModal()
        switch response {
        case .alertFirstButtonReturn:
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                _ = self?.sendDaemonCommandSync("CALL_ACTION:ANSWER_SPEAKER")
            }
        case .alertSecondButtonReturn:
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                _ = self?.sendDaemonCommandSync("CALL_ACTION:REJECT")
            }
        case .alertThirdButtonReturn:
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                _ = self?.sendDaemonCommandSync("CALL_ACTION:REJECT_SMS")
            }
        default:
            break
        }
    }

    // MARK: - 1-Click Native Lossless Screenshot & 2-Way Image Clipboard (TCP :7240 Binary "SCRN", "GIMG", "PIMG")

    private func requestPhoneBinaryImage(magic4: String) -> Data? {
        for host in daemonTargetHosts() {
            let fd = connectTCPSocket(host: host, port: 7240, timeoutSec: 4)
            if fd >= 0 {
                defer { close(fd) }
                var tv = timeval(tv_sec: 5, tv_usec: 0)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                guard let authHdr = SamportCrypto.shared.buildTcpAuthPreamble(innerMagic: magic4),
                      sendAll(fd: fd, bytes: authHdr) else { continue }
                guard let statusBytes = recvExact(fd: fd, count: 4, retryOnTimeout: false, isRunning: { true }),
                      String(bytes: statusBytes, encoding: .utf8) == "OKIM" else { continue }
                guard let lenBytes = recvExact(fd: fd, count: 4, retryOnTimeout: false, isRunning: { true }) else { continue }
                let length = (Int(lenBytes[0]) << 24) | (Int(lenBytes[1]) << 16) | (Int(lenBytes[2]) << 8) | Int(lenBytes[3])
                guard length > 64 && length <= 35 * 1024 * 1024 else { continue }
                guard let imgBytes = recvExact(fd: fd, count: length, retryOnTimeout: false, isRunning: { true }) else { continue }
                return Data(imgBytes)
            }
        }
        return nil
    }

    func capturePhoneScreenshotToClipboard() {
        let dev = phoneDeviceName
        statusLabel?.stringValue = tr("Đang chụp màn hình \(dev)...", "Capturing \(dev) screenshot...")
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            guard let pngData = self.requestPhoneBinaryImage(magic4: "SCRN"),
                  let img = NSImage(data: pngData) else {
                DispatchQueue.main.async {
                    self.showFloatingToastBanner(
                        title: self.tr("Không thể chụp màn hình \(dev)", "Failed to Capture \(dev) Screenshot"),
                        subtitle: self.tr("Hãy kiểm tra kết nối với điện thoại", "Check phone connection"),
                        body: "",
                        isOTP: false
                    )
                    self.updateToggleUI()
                }
                return
            }
            DispatchQueue.main.async {
                // Write a single NSPasteboardItem with PNG (+ TIFF representation) so Cmd+V never pastes 2 duplicate images
                let pb = NSPasteboard.general
                pb.clearContents()
                let item = NSPasteboardItem()
                item.setData(pngData, forType: .png)
                if let tiff = img.tiffRepresentation {
                    item.setData(tiff, forType: .tiff)
                }
                pb.writeObjects([item])
                self.statusLabel?.stringValue = self.tr("Đã copy ảnh chụp màn hình \(dev)", "\(dev) screenshot copied")
                self.statusLabel?.textColor = .systemGreen
                self.showFloatingToastBanner(
                    title: self.tr("Đã chụp màn hình \(dev) vào Clipboard", "\(dev) Screenshot Copied to Clipboard"),
                    subtitle: self.tr("Nhấn ⌘V để dán ngay vào ứng dụng trên Mac", "Press ⌘V to paste into any Mac app"),
                    body: "",
                    isOTP: true
                )
            }
        }
    }

    func pullLatestPhoneImageToClipboard() {
        let dev = phoneDeviceName
        statusLabel?.stringValue = tr("Đang lấy ảnh mới nhất từ \(dev)...", "Pulling latest image from \(dev)...")
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            guard let imgData = self.requestPhoneBinaryImage(magic4: "GIMG"),
                  let img = NSImage(data: imgData) else {
                DispatchQueue.main.async {
                    self.showFloatingToastBanner(
                        title: self.tr("Không tìm thấy ảnh mới trên \(dev)", "No Recent Image Found on \(dev)"),
                        subtitle: "",
                        body: "",
                        isOTP: false
                    )
                    self.updateToggleUI()
                }
                return
            }
            DispatchQueue.main.async {
                let pb = NSPasteboard.general
                pb.clearContents()
                pb.writeObjects([img])
                self.statusLabel?.stringValue = self.tr("Đã copy ảnh từ \(dev) vào Clipboard", "Photo from \(dev) copied to Clipboard")
                self.statusLabel?.textColor = .systemGreen
                self.showFloatingToastBanner(
                    title: self.tr("Đã lấy ảnh mới nhất từ \(dev) vào Clipboard", "Latest Photo from \(dev) Copied to Clipboard"),
                    subtitle: self.tr("Nhấn ⌘V để dán ngay vào ứng dụng trên Mac", "Press ⌘V to paste into any Mac app"),
                    body: "",
                    isOTP: true
                )
            }
        }
    }

    private func extractPasteboardImagePNGData() -> Data? {
        let pb = NSPasteboard.general
        if let png = pb.data(forType: .png), !png.isEmpty {
            return png
        }
        if let tiff = pb.data(forType: .tiff),
           let rep = NSBitmapImageRep(data: tiff),
           let png = rep.representation(using: .png, properties: [:]) {
            return png
        }
        if let imgs = pb.readObjects(forClasses: [NSImage.self], options: nil) as? [NSImage],
           let first = imgs.first,
           let tiff = first.tiffRepresentation,
           let rep = NSBitmapImageRep(data: tiff),
           let png = rep.representation(using: .png, properties: [:]) {
            return png
        }
        return nil
    }

    func pasteImageToPhone(pngData: Data) {
        let dev = phoneDeviceName
        statusLabel?.stringValue = tr("Đang gửi ảnh sang \(dev)...", "Sending image to \(dev)...")
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            var success = false
            for host in self.daemonTargetHosts() {
                let fd = connectTCPSocket(host: host, port: 7240, timeoutSec: 4)
                if fd >= 0 {
                    defer { close(fd) }
                    guard let authHdr = SamportCrypto.shared.buildTcpAuthPreamble(innerMagic: "PIMG") else { continue }
                    var hdr = authHdr
                    var lenBE = UInt32(pngData.count).bigEndian
                    withUnsafeBytes(of: &lenBE) { hdr.append(contentsOf: $0) }
                    guard sendAll(fd: fd, bytes: hdr),
                          sendAll(fd: fd, bytes: Array(pngData)) else { continue }
                    var tv = timeval(tv_sec: 4, tv_usec: 0)
                    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                    var buf = [UInt8](repeating: 0, count: 512)
                    let n = recv(fd, &buf, buf.count, 0)
                    if n > 0, let s = String(bytes: buf[0..<n], encoding: .utf8), s.hasPrefix("OK:") {
                        success = true
                        break
                    }
                }
            }
            DispatchQueue.main.async {
                if success {
                    self.statusLabel?.stringValue = self.tr("Đã gửi ảnh sang Bộ sưu tập \(dev)", "Image saved to \(dev) Gallery")
                    self.statusLabel?.textColor = .systemGreen
                    self.showFloatingToastBanner(
                        title: self.tr("Đã gửi ảnh từ Clipboard Mac sang \(dev)", "Sent Mac Clipboard Image to \(dev)"),
                        subtitle: self.tr("Đã lưu vào Bộ sưu tập (Pictures/Samport) & Download", "Saved to Gallery (Pictures/Samport) & Download"),
                        body: "",
                        isOTP: false
                    )
                } else {
                    self.updateToggleUI()
                }
            }
        }
    }

    // MARK: - 2-Way Browser & Link Handoff (Safari / Chrome <-> Samsung Galaxy)

    private func detectActiveMacBrowserOrClipboardURL() -> String? {
        // 1. Check if Clipboard already holds an http(s) URL
        if let clip = NSPasteboard.general.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines),
           (clip.hasPrefix("https://") || clip.hasPrefix("http://")),
           !clip.contains(" ") && !clip.contains("\n") {
            return clip
        }
        // 2. Query Safari or Google Chrome via AppleScript
        let scripts = [
            "tell application \"System Events\" to if exists (processes where name is \"Safari\") then tell application \"Safari\" to if (count of windows) > 0 then return URL of current tab of front window",
            "tell application \"System Events\" to if exists (processes where name is \"Google Chrome\") then tell application \"Google Chrome\" to if (count of windows) > 0 then return URL of active tab of front window"
        ]
        for sc in scripts {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", sc]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = pipe
            do {
                try proc.run()
                proc.waitUntilExit()
                let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                if out.hasPrefix("https://") || out.hasPrefix("http://") {
                    return out
                }
            } catch {}
        }
        return nil
    }

    func handoffMacUrlToPhone() {
        let dev = phoneDeviceName
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            guard let urlStr = self.detectActiveMacBrowserOrClipboardURL() else {
                DispatchQueue.main.async {
                    self.showFloatingToastBanner(
                        title: self.tr("Không tìm thấy URL để gửi sang \(dev)", "No Active URL Found"),
                        subtitle: self.tr("Hãy mở một trang trên Safari / Chrome hoặc copy link vào Clipboard", "Open a page in Safari/Chrome or copy a link first"),
                        body: "",
                        isOTP: false
                    )
                }
                return
            }
            let b64 = urlStr.data(using: .utf8)?.base64EncodedString() ?? ""
            let resp = self.sendDaemonCommandSync("OPEN_URL:\(b64)") ?? ""
            DispatchQueue.main.async {
                if resp.hasPrefix("OK:") {
                    self.showFloatingToastBanner(
                        title: self.tr("Đã mở trang web trên \(dev)", "Opened Web Page on \(dev)"),
                        subtitle: urlStr,
                        body: "",
                        isOTP: false
                    )
                }
            }
        }
    }

    func pullBrowserUrlFromPhone() {
        let dev = phoneDeviceName
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            guard let self = self else { return }
            guard let resp = self.sendDaemonCommandSync("GET_BROWSER_URL"),
                  resp.hasPrefix("BROWSER_URL:") else { return }
            let b64 = String(resp.dropFirst("BROWSER_URL:".count))
            let urlStr = self.decodeBase64UTF8(b64).trimmingCharacters(in: .whitespacesAndNewlines)
            DispatchQueue.main.async {
                if SamportCrypto.isValidHttpUrl(urlStr), let url = URL(string: urlStr) {
                    NSWorkspace.shared.open(url)
                    self.showFloatingToastBanner(
                        title: self.tr("Đã mở trang web từ \(dev) lên Mac", "Opened Web Page from \(dev) on Mac"),
                        subtitle: urlStr,
                        body: "",
                        isOTP: false
                    )
                } else {
                    self.showFloatingToastBanner(
                        title: self.tr("Không tìm thấy trang web đang mở trên \(dev)", "No Active Web Page Found on \(dev)"),
                        subtitle: self.tr("Mẹo: Bạn cũng có thể bấm Chia sẻ -> 'Open on Mac / PC (Samport)' trên điện thoại", "Tip: You can also use Share -> 'Open on Mac / PC (Samport)' on your phone"),
                        body: "",
                        isOTP: false
                    )
                }
            }
        }
    }

    private func lockMacScreenNow() {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/pmset")
        proc.arguments = ["displaysleepnow"]
        try? proc.run()
    }

    // MARK: - Native macOS Notification Center (UNUserNotificationCenter) — Single Unified System Notification

    func setupNativeNotifications() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self

        let openAction = UNNotificationAction(
            identifier: "OPEN_ON_FOLD8",
            title: tr("Mở trên \(phoneDeviceName)", "Open on \(phoneDeviceName)"),
            options: [.foreground]
        )
        let dismissAction = UNNotificationAction(
            identifier: "DISMISS_NOTIF",
            title: tr("Đóng", "Dismiss"),
            options: [.destructive]
        )
        let category = UNNotificationCategory(
            identifier: "SAMPORT_PHONE_NOTIF",
            actions: [openAction, dismissAction],
            intentIdentifiers: [],
            options: [.customDismissAction]
        )
        center.setNotificationCategories([category])
        center.requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        // Show native macOS system banner + sound even while Samport is the active foreground app
        completionHandler([.banner, .list, .sound])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        defer { completionHandler() }
        if response.actionIdentifier == "DISMISS_NOTIF" || response.actionIdentifier == UNNotificationDismissActionIdentifier {
            return
        }
        let userInfo = response.notification.request.content.userInfo
        if let pkg = userInfo["packageName"] as? String, !pkg.isEmpty {
            let b64 = pkg.data(using: .utf8)?.base64EncodedString() ?? ""
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                _ = self?.sendDaemonCommandSync("OPEN_APP:\(b64)")
            }
            DispatchQueue.main.async { [weak self] in
                guard let self = self else { return }
                if self.wfdSession == nil {
                    if self.phoneRemoteReady {
                        self.startDeXSession()
                    } else {
                        self.window?.makeKeyAndOrderFront(nil)
                        NSApp.activate(ignoringOtherApps: true)
                    }
                } else {
                    self.dexWindow?.makeKeyAndOrderFront(nil)
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
        }
    }

    private func deliverFallbackSystemNotification(title: String, subtitle: String, body: String) {
        let safeTitle = title.replacingOccurrences(of: "\"", with: "'").replacingOccurrences(of: "\\", with: "")
        let safeSub = subtitle.replacingOccurrences(of: "\"", with: "'").replacingOccurrences(of: "\\", with: "")
        let safeBody = (body.isEmpty ? subtitle : body).replacingOccurrences(of: "\"", with: "'").replacingOccurrences(of: "\\", with: "")
        DispatchQueue.global(qos: .utility).async {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            let script = safeSub.isEmpty
                ? "display notification \"\(safeBody)\" with title \"\(safeTitle)\""
                : "display notification \"\(safeBody)\" with title \"\(safeTitle)\" subtitle \"\(safeSub)\""
            proc.arguments = ["-e", script]
            try? proc.run()
        }
    }

    func showFloatingToastBanner(
        title: String,
        subtitle: String,
        body: String,
        isOTP: Bool,
        appIconPNG: Data? = nil,
        showPhoneBadge: Bool = false,
        packageName: String = ""
    ) {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { [weak self] settings in
            guard let self = self else { return }
            if settings.authorizationStatus == .denied {
                self.deliverFallbackSystemNotification(title: title, subtitle: subtitle, body: body)
                return
            }

            let content = UNMutableNotificationContent()
            content.title = title
            content.subtitle = subtitle
            content.body = body
            content.sound = .default
            if !packageName.isEmpty {
                content.categoryIdentifier = "SAMPORT_PHONE_NOTIF"
                content.userInfo = ["packageName": packageName]
            }

            if let png = appIconPNG, png.count > 32 {
                let tmpURL = URL(fileURLWithPath: NSTemporaryDirectory())
                    .appendingPathComponent("samport_icon_\(UUID().uuidString).png")
                if (try? png.write(to: tmpURL)) != nil {
                    if let att = try? UNNotificationAttachment(
                        identifier: "appIcon",
                        url: tmpURL,
                        options: [UNNotificationAttachmentOptionsTypeHintKey: "public.png"]
                    ) {
                        content.attachments = [att]
                    } else {
                        try? FileManager.default.removeItem(at: tmpURL)
                    }
                }
            }

            let req = UNNotificationRequest(
                identifier: "samport.\(UUID().uuidString)",
                content: content,
                trigger: nil
            )
            center.add(req) { [weak self] err in
                if err != nil {
                    self?.deliverFallbackSystemNotification(title: title, subtitle: subtitle, body: body)
                }
            }
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
