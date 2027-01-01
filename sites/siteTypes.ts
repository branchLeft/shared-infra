/** The shape of the hostname registry in `sites.ts`. See siteTypes.comments.md, block 1. */

/** Where a site's traffic goes on the Hetzner private network. */
export interface PrivateUpstream {
  /** A host name from the estate address plan (`@branchleft/hetzner-host`), not an address. See siteTypes.comments.md, block 2. */
  host: string;
  /** Port the service listens on over the private network. */
  port: number;
}

/** Where a Ghost site's uploads are stored: an S3-compatible host and one bucket on it. */
export interface SiteMedia {
  /** The object-storage host, a bare hostname (path-style: the bucket is the first path segment). */
  host: string;
  /** The tenant's own bucket, `branchleft-media-<slug>`. */
  bucket: string;
}

/** One literal path of a site that goes to a different private upstream. See siteTypes.comments.md, block 18. */
export interface PathRoute {
  /** The one literal path, matched exactly as the client sent it. */
  path: string;
  /** The one method proxied; every other method on the path is answered 405 by the edge. */
  method: 'POST';
  /** Where a request for `path` goes instead of the site's own `privateUpstream`. */
  upstream: PrivateUpstream;
  /** The body cap on `path`, in binary units; it replaces the site's cap on this path only. */
  requestBodyMaxSize: string;
}

export interface EdgeSite {
  /** This site's identifier in generated config and log output. */
  name: string;
  /** Every hostname routed to this site. Each gets a certificate-map entry. */
  hostnames: string[];
  /** See siteTypes.comments.md, block 3. */
  cloudRunService?: string;
  /** See siteTypes.comments.md, block 4. */
  region?: string;
  /** Set for any site with an authenticated authoring surface. See siteTypes.comments.md, block 5. */
  injectionWafPreviewOnly?: boolean;
  /** See siteTypes.comments.md, block 6. */
  backend?: 'ghost' | 'nextcloud' | 'other';
  /** A `ghost` site's media bucket. See siteTypes.comments.md, block 7. */
  media?: SiteMedia;
  /** A signed-in session the edge verifies with the site itself before the CrowdSec bouncer and AppSec. See siteTypes.comments.md, block 8. */
  trustedSession?: 'ghost-staff';
  /** A `ghost` site whose Content API answers only the sign-up box's three reads: hetzner/edge/render.md, "Content API". */
  contentApi?: 'sign-up-box-only';
  /** A `ghost` site that takes no webmentions from other sites: hetzner/edge/render.md, "Webmentions". */
  webmentions?: 'refused';
  /** Maximum request body the edge accepts, as a Caddy size string in binary units (`MiB`, never `MB`). See siteTypes.comments.md, block 9. */
  requestBodyMaxSize?: string;
  /** See siteTypes.comments.md, block 10. */
  discardRoute?: string;
  /** See siteTypes.comments.md, block 11. */
  publicPaths?: string[];
  /** See siteTypes.comments.md, block 12. */
  publicReadOnlyPaths?: string[];
  /** See siteTypes.comments.md, block 19. */
  refusedPaths?: string[];
  /** See siteTypes.comments.md, block 13. */
  probePath?: string;
  /** One literal path of a site that exists only to receive signed callbacks from an outside sender. See siteTypes.comments.md, block 14. */
  inboundWebhookPath?: string;
  /** See siteTypes.comments.md, block 18. */
  pathRoute?: PathRoute;
  /** See siteTypes.comments.md, block 15. */
  signedObjectGateway?: boolean;
  /** Where the Hetzner edge proxies this site. See siteTypes.comments.md, block 16. */
  privateUpstream?: PrivateUpstream;
}

/** A host-level redirect, e.g. `www.example.com` → `example.com`. */
export interface HostRedirect {
  /** The hostname that should redirect rather than serve content. */
  from: string;
  /** The hostname to redirect to. */
  to: string;
  /**
   * Serve the redirect as a 302 rather than a 301. Browsers keep a 301, so a
   * redirect that will not stay permanent must say so.
   */
  temporary?: boolean;
  /**
   * The explicit switch. `true` renders the redirect whether or not `to` is a
   * site this edge serves; `false` keeps it off. Left unset, it renders only
   * once `to` is a site this edge serves (the default for canonical redirects).
   */
  switchedOn?: boolean;
}

/** See siteTypes.comments.md, block 17. */
export interface StaticSite {
  /** This site's identifier in generated config and log output, and the key its content (page or files) is looked up by. */
  name: string;
  /** The single hostname this content answers on. No `www`, no wildcard -- each needs its own deliberate entry; a named subdomain such as `sites.` is one such entry. */
  hostname: string;
}
