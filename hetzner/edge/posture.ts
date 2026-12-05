// Narrative moved to hetzner/edge/posture.md, "Module header".
export interface EdgePosture {
  // Narrative moved to hetzner/edge/posture.md, "crowdsec".
  crowdsec: 'detect-only' | 'inband-only' | 'enforcing';
  // Narrative moved to hetzner/edge/posture.md, "rateLimit".
  rateLimit: 'off' | 'enforcing';
  // Narrative moved to hetzner/edge/posture.md, "membersMagicLinkRateLimit".
  membersMagicLinkRateLimit: 'off' | 'enforcing';
}

export const POSTURE: EdgePosture = {
  crowdsec: 'enforcing',
  rateLimit: 'enforcing',
  membersMagicLinkRateLimit: 'enforcing',
};

/** See posture.comments.md, block 1. */
export const RATE_LIMIT_EVENTS = 200;
export const RATE_LIMIT_WINDOW_SECONDS = 60;

// Narrative in hetzner/edge/posture.md, "Nextcloud throttle".
export const NEXTCLOUD_RATE_LIMIT_EVENTS = 1200;

// Narrative in hetzner/edge/posture.md, "Ban length".
export const BAN_LADDER_MINUTES = [10, 30, 120, 240] as const;
export const BAN_LADDER_WINDOW = '24h';

// Narrative in hetzner/edge/posture.md, "Watch-only scenarios".
export const WATCH_ONLY_SCENARIOS = ['crowdsecurity/crowdsec-appsec-outofband'] as const;

// Narrative moved to hetzner/edge/posture.md, "Members magic-link send path".
export const MEMBERS_MAGIC_LINK_RATE_LIMIT_EVENTS = 5;
export const MEMBERS_MAGIC_LINK_RATE_LIMIT_WINDOW_SECONDS = 60;

// See posture.comments.md, block 2.
export const MEMBERS_MAGIC_LINK_HOURLY_RATE_LIMIT_EVENTS = 10;
export const MEMBERS_MAGIC_LINK_HOURLY_RATE_LIMIT_WINDOW_SECONDS = 3600;

// Narrative moved to hetzner/edge/posture.md, "Inbound webhook path".
export const WEBHOOK_RATE_LIMIT_EVENTS = 10;
export const WEBHOOK_RATE_LIMIT_WINDOW_SECONDS = 60;

/** See posture.comments.md, block 3. */
export const TLS_PROTOCOLS = ['tls1.2', 'tls1.3'] as const;
