package mesh

import "tailscale.com/net/netns"

// The adapter is a userspace WireGuard node that installs no routes, so it has
// no routing loop for netns to prevent. Left enabled, netns binds every relay
// and peer socket to the default-route interface, which breaks reaching a
// relay over any other route: a VPN, a Docker bridge or a second NIC.
func init() { netns.SetEnabled(false) }
