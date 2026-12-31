// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <stdbool.h>

/// Answers the WireGuard app on 127.0.0.1:51820 and sends packets for 10.7.0.1 back to the phone,
/// which is what LocalDevVPN did. Returns 0, or an errno value (EADDRINUSE: another app has the port).
int henge_loopback_start(void);
void henge_loopback_stop(void);
/// Packets sent back so far: says whether traffic really went through this responder.
int henge_loopback_reflected(void);
/// Waits until something answers at 10.7.0.1. After the responder restarts, the WireGuard app needs
/// about 15 s to notice and handshake again. Works with any loopback VPN.
bool henge_loopback_wait(int seconds);
