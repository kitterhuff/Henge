// SPDX-License-Identifier: GPL-2.0-or-later
import Foundation
import Darwin

/// Last resort when Bonjour finds no `_remotepairing._tcp` port: list the ports open on `host` in the range
/// iOS picks the RemotePairing port from (49152...65535). The caller tries each with StikJIT.
/// shortcut: plain TCP connect scan, ~10 s worst case; drop it once Bonjour lookup works on every device.
enum RSDPortScanner {
    /// Ports that are open but never RemotePairing: lockdownd.
    static let known: Set<UInt16> = [62078]

    static func openPorts(host: String = "10.7.0.1", range: ClosedRange<UInt16> = 49152...65535,
                          batch: Int = 512, waitMs: Int32 = 250) -> [UInt16] {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else { return [] }

        var open: [UInt16] = []
        let ports = Array(range)
        var start = 0
        while start < ports.count {
            let chunk = ports[start..<min(start + batch, ports.count)]
            start += batch
            var fds: [pollfd] = []
            var portFor: [Int32: UInt16] = [:]
            for port in chunk {
                let fd = socket(AF_INET, SOCK_STREAM, 0)
                guard fd >= 0 else { continue }
                _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
                var a = addr
                a.sin_port = port.bigEndian
                let rc = withUnsafePointer(to: &a) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                if rc == 0 || errno == EINPROGRESS {
                    fds.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0))
                    portFor[fd] = port
                } else {
                    close(fd)
                }
            }
            // poll returns at the first socket that is ready, usually a closed port's refusal, so keep polling until
            // every port in the batch has answered or the time is up.
            let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(waitMs) * 1_000_000
            var waiting = fds.count
            while waiting > 0 {
                let now = DispatchTime.now().uptimeNanoseconds
                if now >= deadline { break }
                if poll(&fds, nfds_t(fds.count), Int32((deadline - now) / 1_000_000) + 1) <= 0 { break }
                for i in fds.indices where fds[i].fd >= 0 && fds[i].revents != 0 {
                    var err: Int32 = 0
                    var len = socklen_t(MemoryLayout<Int32>.size)
                    getsockopt(fds[i].fd, SOL_SOCKET, SO_ERROR, &err, &len)
                    if err == 0, fds[i].revents & Int16(POLLOUT) != 0, let port = portFor[fds[i].fd],
                       !known.contains(port) { open.append(port) }
                    close(fds[i].fd)
                    fds[i].fd = -1 // poll ignores it from now on
                    waiting -= 1
                }
            }
            for p in fds where p.fd >= 0 { close(p.fd) }
        }
        return open
    }
}
