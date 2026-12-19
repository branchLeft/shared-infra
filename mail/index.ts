import { mx1, mx1Ipv4Address, mx1Ipv6Address, mx1Rdns } from './server';
import { mailFirewall } from './firewall';

// Re-exported so `pulumi stack output` can confirm the imported resources'
// live values without a separate `hcloud` lookup.
export const mx1ServerId = mx1.id;
export const mx1PublicIpv4 = mx1Ipv4Address;
export const mx1PublicIpv6 = mx1Ipv6Address;
// The PTR name a receiver's `dig -x` on mx1PublicIpv4 must return.
export const mx1PtrName = mx1Rdns.dnsPtr;
export const mailFirewallId = mailFirewall.id;
