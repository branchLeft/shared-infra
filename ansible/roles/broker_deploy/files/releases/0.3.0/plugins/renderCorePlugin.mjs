// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/brand.js
var FieldValidationError = class extends Error {
  field;
  constructor(field, message) {
    super(message);
    this.field = field;
    this.name = "FieldValidationError";
  }
};
function describeType(value) {
  if (value === null)
    return "null";
  if (value === void 0)
    return "undefined";
  return typeof value;
}
function assertString(value, field) {
  if (typeof value !== "string") {
    throw new FieldValidationError(field, `${field} must be a string, got ${describeType(value)}.`);
  }
}
function assertNumber(value, field) {
  if (typeof value !== "number" || Number.isNaN(value)) {
    throw new FieldValidationError(field, `${field} must be a number, got ${describeType(value)}.`);
  }
}
var SLUG_PATTERN = /^[a-z]([a-z0-9-]*[a-z0-9])?$/;
var MAX_SLUG_LENGTH = 63;
function validateSlug(value) {
  assertString(value, "slug");
  if (!SLUG_PATTERN.test(value)) {
    throw new FieldValidationError("slug", `slug "${value}" must start with a lowercase letter, end with a lowercase letter or digit, and contain only lowercase letters, digits and hyphens in between.`);
  }
  if (value.length > MAX_SLUG_LENGTH) {
    throw new FieldValidationError("slug", `slug "${value}" is ${value.length} characters; must be at most ${MAX_SLUG_LENGTH}.`);
  }
  return value;
}
var DIGEST_PINNED_PATTERN = /^[a-z0-9][a-z0-9._/-]*(:[\w.-]+)?@sha256:[0-9a-f]{64}$/;
function validateDigestPinnedRef(value) {
  assertString(value, "image");
  if (!DIGEST_PINNED_PATTERN.test(value)) {
    throw new FieldValidationError("image", `image "${value}" must be a digest-pinned reference: "<name>[:<tag>]@sha256:<64 hex characters>". A floating tag with no digest can move under the tenant without a descriptor change.`);
  }
  return value;
}
var TENANT_UID_MIN = 3e4;
var TENANT_UID_MAX = 30999;
function validateTenantUid(value) {
  assertNumber(value, "uid");
  if (!Number.isInteger(value) || value < TENANT_UID_MIN || value > TENANT_UID_MAX) {
    throw new FieldValidationError("uid", `uid ${value} must be an integer in the reserved tenant range ${TENANT_UID_MIN}-${TENANT_UID_MAX}.`);
  }
  return value;
}
function validatePort(value, field = "port") {
  assertNumber(value, field);
  if (!Number.isInteger(value) || value < 1 || value > 65535) {
    throw new FieldValidationError(field, `${field} ${value} must be an integer in 1-65535.`);
  }
  return value;
}
var PRIVATE_IPV4_RANGES = [
  [167772160, 184549375],
  // 10.0.0.0/8
  [2886729728, 2887778303],
  // 172.16.0.0/12
  [3232235520, 3232301055]
  // 192.168.0.0/16
];
function ipv4ToInt(address) {
  const octets = address.split(".");
  if (octets.length !== 4)
    return void 0;
  let value = 0;
  for (const octet of octets) {
    if (!/^\d{1,3}$/.test(octet))
      return void 0;
    const part = Number(octet);
    if (part > 255)
      return void 0;
    if (octet.length > 1 && octet.startsWith("0"))
      return void 0;
    value = value * 256 + part;
  }
  return value;
}
function validatePrivateIpV4(value) {
  assertString(value, "appHostIp");
  const asInt = ipv4ToInt(value);
  if (asInt === void 0) {
    throw new FieldValidationError("appHostIp", `appHostIp "${value}" is not a dotted-quad IPv4 address.`);
  }
  if (!PRIVATE_IPV4_RANGES.some(([low, high]) => asInt >= low && asInt <= high)) {
    throw new FieldValidationError("appHostIp", `appHostIp "${value}" is not in a private IPv4 range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).`);
  }
  return value;
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/mail.js
var TENANT_SENDING_LOCAL_PART = "hello";
var SITE_MAIL_PARENT = "sites.publicpress.co.uk";
function sendingDomainOf(identity, zones) {
  if (identity.kind === "demo")
    return zones.demoMailDomain;
  if (identity.kind === "site")
    return `${identity.slug}.${SITE_MAIL_PARENT}`;
  return identity.domain;
}
function credentialDomainOf(identity, zones, uid) {
  if (identity.kind === "demo")
    return `slot-${uid}.${zones.demoMailDomain}`;
  return sendingDomainOf(identity, zones);
}
function renderSendingAddress(identity, zones) {
  if (identity.kind === "site") {
    throw new Error("a site sending identity has no rendered address until its local part is built");
  }
  const localPart = identity.kind === "demo" ? identity.localPart : TENANT_SENDING_LOCAL_PART;
  return `${localPart}@${sendingDomainOf(identity, zones)}`;
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/media.js
var MEDIA_BUCKET_PREFIX = "branchleft-media-";
function mediaBucketName(slug) {
  return `${MEDIA_BUCKET_PREFIX}${slug}`;
}
function validateMediaBucket(slug, media) {
  if (media.kind !== "s3")
    return;
  const expected = mediaBucketName(slug);
  if (media.bucket !== expected) {
    throw new FieldValidationError("media.bucket", `media.bucket "${media.bucket}" must be "${expected}", the bucket this slug alone derives \u2014 a descriptor may never name another tenant's bucket.`);
  }
}
function mediaPublicBaseUrl(endpoint, slug) {
  if (!endpoint.startsWith("https://")) {
    throw new FieldValidationError("media.endpoint", `media.endpoint "${endpoint}" must be https. Ghost embeds this base URL in every published post, so an http endpoint would publish cleartext media URLs no later config change can recall.`);
  }
  let end = endpoint.length;
  while (end > 0 && endpoint.charAt(end - 1) === "/") {
    end -= 1;
  }
  const host = endpoint.slice(0, end);
  if (host.slice("https://".length).includes("/")) {
    throw new FieldValidationError("media.endpoint", `media.endpoint "${endpoint}" must be a bare host, with no path \u2014 the bucket is the first path segment under it.`);
  }
  return `${host}/${mediaBucketName(slug)}`;
}
var GATEWAY_FOLDER_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
var GATEWAY_SHARD_PATTERN = /^(?!.*\.\.)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
function validateMediaFolder(slug, media) {
  if (media.kind !== "gateway")
    return;
  const folder = media.folder;
  if (!GATEWAY_FOLDER_PATTERN.test(folder)) {
    throw new FieldValidationError("media.folder", `media.folder must be the tenant's opaque random folder: 16 to 128 letters, digits, "_" or "-" (the gateway's own folder rule).`);
  }
  if (folder.toLowerCase().includes(slug.toLowerCase())) {
    throw new FieldValidationError("media.folder", `media.folder must not equal or contain the slug "${slug}". Ghost writes the folder into every published media URL, so it must be opaque, never the tenant's name.`);
  }
}
function validateMediaShard(slug, media) {
  if (media.kind !== "gateway")
    return;
  const shard = media.shard;
  if (!GATEWAY_SHARD_PATTERN.test(shard)) {
    throw new FieldValidationError("media.shard", `media.shard "${shard}" must be a well-formed bucket name (the gateway's own bucket rule).`);
  }
  if (shard.startsWith(MEDIA_BUCKET_PREFIX) || shard.includes(slug)) {
    throw new FieldValidationError("media.shard", `media.shard "${shard}" must be one of the shared shard buckets: not a per-tenant bucket and not a name that contains the slug "${slug}".`);
  }
}
function bareHttpsOrigin(value, field) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new FieldValidationError(field, `${field} must be an https origin, https://<host>.`);
  }
  let end = value.length;
  while (end > 0 && value.charAt(end - 1) === "/") {
    end -= 1;
  }
  const trimmed = value.slice(0, end);
  if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "" || parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "" || trimmed !== parsed.origin) {
    throw new FieldValidationError(field, `${field} "${value}" must be a bare https origin, https://<host>, with no path, query or credentials.`);
  }
  return trimmed;
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/yaml.js
var INDENT = "  ";
var UNQUOTABLE = /[\u0000-\u001f\u007f-\u009f]/;
function quote(value) {
  const offending = UNQUOTABLE.exec(value);
  if (offending) {
    const code = offending[0].codePointAt(0) ?? 0;
    throw new Error(`toYaml: refusing to emit a string containing U+${code.toString(16).toUpperCase().padStart(4, "0")} at index ${offending.index}. A control character in a quoted scalar is either re-read as document structure or silently transformed, so there is no faithful single-quoted form of it.`);
  }
  return `'${value.replaceAll("'", "''")}'`;
}
function scalar(value) {
  if (typeof value === "string")
    return quote(value);
  if (typeof value === "boolean")
    return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`toYaml: ${value} is not a finite number.`);
    }
    return String(value);
  }
  throw new Error(`toYaml: unsupported scalar ${typeof value}.`);
}
function isContainer(value) {
  return typeof value === "object" && value !== null;
}
function emit(value, depth, lines) {
  const pad = INDENT.repeat(depth);
  if (Array.isArray(value)) {
    if (value.length === 0) {
      throw new Error("toYaml: an empty sequence has no unambiguous block form.");
    }
    for (const item of value) {
      if (isContainer(item)) {
        const nested = [];
        emit(item, depth + 1, nested);
        lines.push(`${pad}- ${nested[0].slice((depth + 1) * INDENT.length)}`);
        lines.push(...nested.slice(1));
      } else {
        lines.push(`${pad}- ${scalar(item)}`);
      }
    }
    return;
  }
  if (isContainer(value)) {
    const entries = Object.entries(value);
    if (entries.length === 0) {
      throw new Error("toYaml: an empty mapping has no unambiguous block form.");
    }
    for (const [key, child] of entries) {
      quote(key);
      if (isContainer(child)) {
        lines.push(`${pad}${key}:`);
        emit(child, depth + 1, lines);
      } else {
        lines.push(`${pad}${key}: ${scalar(child)}`);
      }
    }
    return;
  }
  lines.push(`${pad}${scalar(value)}`);
}
function toYaml(document) {
  const lines = [];
  emit(document, 0, lines);
  return `${lines.join("\n")}
`;
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/spool.js
var MAIL_SPOOL_STACK = "mail-spool";
var MAIL_SPOOL_SERVICE = "mail-spool";
var MAIL_SPOOL_HTTP_PORT = 8080;
var MAIL_SPOOL_SMTP_PORT = 2525;
var MAIL_SPOOL_BASE_URL = `http://${MAIL_SPOOL_SERVICE}:${MAIL_SPOOL_HTTP_PORT}`;
var DATA_MOUNT_PATH = "/data";
var DB_PATH = `${DATA_MOUNT_PATH}/spool.sqlite`;
var MAIL_SPOOL_SECRETS_PATH = `/etc/branchleft/${MAIL_SPOOL_STACK}.env`;
function mailSpoolNetworkName(uid) {
  return `branchleft-mail-${uid}`;
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/naming.js
var TENANT_DB_PREFIX = "ghost_";
var MAX_TENANT_SLUG_LENGTH = 32 - TENANT_DB_PREFIX.length;
var TENANT_NAME_REGISTER = [
  { name: "website", kind: "infrastructure" },
  { name: "edge", kind: "infrastructure" },
  { name: "db", kind: "infrastructure" },
  { name: "monitoring", kind: "infrastructure" },
  { name: "nextcloud1", kind: "infrastructure" },
  { name: "mail-spool", kind: "infrastructure" },
  { name: "publicpress-website", kind: "infrastructure" },
  { name: "activitypub", kind: "infrastructure" },
  { name: "blog", kind: "tenant", repo: "branchLeft/ghost-tenant-blog" }
];
var RESERVED_STACK_NAMES = TENANT_NAME_REGISTER.filter((entry) => entry.kind === "infrastructure").map((entry) => entry.name);
function validateSlugAvailability(slug, claimant) {
  if (slug.length > MAX_TENANT_SLUG_LENGTH) {
    throw new FieldValidationError("slug", `slug "${slug}" is ${slug.length} characters; must be at most ${MAX_TENANT_SLUG_LENGTH} so "${TENANT_DB_PREFIX}" plus the slug fits MySQL's 32-character account-name limit.`);
  }
  if (RESERVED_STACK_NAMES.includes(slug)) {
    throw new FieldValidationError("slug", `slug "${slug}" is reserved \u2014 an app host already runs a Compose stack of that name, and a tenant using it would overwrite that stack's directory, secrets file and systemd unit. Reserved: ${RESERVED_STACK_NAMES.join(", ")}.`);
  }
  if (claimant === void 0) {
    return;
  }
  const entry = TENANT_NAME_REGISTER.find((candidate) => candidate.name === slug);
  if (entry === void 0 || entry.kind !== "tenant") {
    return;
  }
  const owns = claimant.kind === "tenant" && claimant.record !== void 0 && claimant.record.slug === slug;
  if (!owns) {
    throw new FieldValidationError("slug", `slug "${slug}" is a registered tenant name and cannot be taken by ${claimant.kind === "demo" ? "a demo" : "a render without that tenant's own record"}.`);
  }
}
function sqlIdentifier(slug) {
  return slug.replaceAll("-", "_");
}
function databaseAndUserName(slug) {
  return `${TENANT_DB_PREFIX}${sqlIdentifier(slug)}`;
}
function validateDatabaseIdentity(slug, database) {
  const expected = databaseAndUserName(slug);
  if (database.name !== expected) {
    throw new FieldValidationError("database.name", `database.name "${database.name}" must be "${expected}", the name this slug alone derives \u2014 a descriptor may never name another tenant's database.`);
  }
  if (database.user !== expected) {
    throw new FieldValidationError("database.user", `database.user "${database.user}" must be "${expected}", the name this slug alone derives \u2014 a descriptor may never name another tenant's database user.`);
  }
}
function stackName(slug) {
  return slug;
}
function secretsEnvPath(slug) {
  return `/etc/branchleft/${stackName(slug)}.env`;
}
function contentVolumeName(slug) {
  return `ghost-${slug}-content`;
}
function adaptersVolumeName(slug) {
  return `ghost-${slug}-adapters`;
}
function metricsVolumeName(slug) {
  return `ghost-${slug}-metrics`;
}
function verdictVolumeName(slug) {
  return `ghost-${slug}-verdict`;
}
function verdictJournalVolumeName(slug) {
  return `ghost-${slug}-verdict-journal`;
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/runtime.js
var DEFAULT_UPLOAD_CEILING_MIB = 128;
var DEFAULT_RSS_BUDGET_MIB = 512;
var MIB = 1024 * 1024;
var MIN_UPLOAD_CEILING_MIB = 16;
var UPLOAD_CEILING_DIVISOR = 4;
function uploadLimits(uploadCeilingMib = DEFAULT_UPLOAD_CEILING_MIB, rssBudgetMib = DEFAULT_RSS_BUDGET_MIB) {
  if (!Number.isInteger(uploadCeilingMib) || uploadCeilingMib < MIN_UPLOAD_CEILING_MIB) {
    throw new Error(`uploadCeilingMib must be an integer of at least ${MIN_UPLOAD_CEILING_MIB}, got ${uploadCeilingMib}.`);
  }
  if (uploadCeilingMib % UPLOAD_CEILING_DIVISOR !== 0) {
    throw new Error(`uploadCeilingMib must be a multiple of ${UPLOAD_CEILING_DIVISOR} so every derived limit is a whole number of MiB, got ${uploadCeilingMib}.`);
  }
  if (!Number.isInteger(rssBudgetMib) || rssBudgetMib <= 0) {
    throw new Error(`rssBudgetMib must be a positive integer, got ${rssBudgetMib}.`);
  }
  return {
    tmpfsSize: `${uploadCeilingMib}m`,
    themeCompressedBytes: uploadCeilingMib / 4 * MIB,
    themeEntryUncompressedBytes: uploadCeilingMib / 4 * MIB,
    themeTotalUncompressedBytes: uploadCeilingMib / 2 * MIB,
    edgeRequestBodyMaxSize: `${uploadCeilingMib / 2}MiB`,
    memoryLimit: `${rssBudgetMib + uploadCeilingMib}m`
  };
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/environment.js
var SECRET_ENV_KEYS = {
  databasePassword: "GHOST_DB_PASSWORD",
  s3AccessKeyId: "GHOST_S3_ACCESS_KEY_ID",
  s3SecretAccessKey: "GHOST_S3_SECRET_ACCESS_KEY",
  /** A `gateway` tenant's gateway-minted key: never a Hetzner key. */
  gatewayAccessKeyId: "GHOST_STORAGE_GATEWAY_KEY_ID",
  gatewaySecretAccessKey: "GHOST_STORAGE_GATEWAY_SECRET",
  mailPassword: "GHOST_MAIL_PASSWORD",
  bulkEmailApiKey: "GHOST_BULK_EMAIL_API_KEY",
  ownerEmail: "GHOST_OWNER_EMAIL",
  analyticsSigningKey: "GHOST_TINYBIRD_ADMIN_TOKEN"
};
var MULTIPART_UPLOAD_THRESHOLD_BYTES = 10485760;
var MULTIPART_CHUNK_SIZE_BYTES = 5242880;
var GATEWAY_MULTIPART_THRESHOLD_BYTES = DEFAULT_UPLOAD_CEILING_MIB * 1024 * 1024 + 1;
var MAIL_CONNECTION_TIMEOUT_MILLISECONDS = 5e3;
var MAIL_GREETING_TIMEOUT_MILLISECONDS = 5e3;
var MAIL_SOCKET_TIMEOUT_MILLISECONDS = 1e4;
var STORAGE_FEATURES = ["images", "media", "files"];
var STATIC_FILE_URL_PREFIX = {
  images: "content/images",
  media: "content/media",
  files: "content/files"
};
var SCANNING_STORAGE_ADAPTER = "ScanningStorageAdapter";
var LOCAL_WRAPPED_ADAPTER = {
  images: "LocalImagesStorage",
  media: "LocalMediaStorage",
  files: "LocalFilesStorage"
};
var QUARANTINE_PATH = "/var/lib/ghost/content/quarantine";
var METRICS_MOUNT_PATH = "/var/lib/ghost/metrics";
var METRICS_TEXTFILE_PATH = `${METRICS_MOUNT_PATH}/scanner.prom`;
var VERDICT_MOUNT_PATH = "/var/lib/ghost/verdict";
var VERDICT_SOCKET_PATH = `${VERDICT_MOUNT_PATH}/verdict.sock`;
var GATEWAY_CA_PATH = "/var/lib/ghost/gateway-ca/authority.pem";
function verdictEnvironment(safety) {
  const env = {};
  if (safety.verdictSource === "trusted-pictures") {
    env["storage__images__verdictSource"] = "trusted-pictures";
  }
  if (safety.verdictSource === "production") {
    for (const feature of STORAGE_FEATURES) {
      env[`storage__${feature}__verdictSource`] = "production";
      env[`storage__${feature}__verdictSocketPath`] = VERDICT_SOCKET_PATH;
    }
    if (safety.inbound !== void 0) {
      env.VERDICT_HOST_INBOUND_PORT = String(safety.inbound.port);
      env.VERDICT_HOST_INBOUND_TLS = safety.inbound.tls;
    }
  }
  return env;
}
var ALLOW_LOCAL_STORAGE_ENV_VAR = "BRANCHLEFT_ALLOW_LOCAL_STORAGE";
function required(name, secretsFilePath) {
  return `\${${SECRET_ENV_KEYS[name]}:?set ${SECRET_ENV_KEYS[name]} in ${secretsFilePath}}`;
}
function requiredKey(key, secretsFilePath) {
  return `\${${key}:?set ${key} in ${secretsFilePath}}`;
}
function bulkCredentialKeyOf(mail) {
  return mail.bulk?.credentialRef ?? SECRET_ENV_KEYS.bulkEmailApiKey;
}
function escapeComposeDollar(value) {
  return value.replaceAll("$", "$$$$");
}
function escapeEnvValues(env) {
  const escaped = {};
  for (const [key, value] of Object.entries(env)) {
    escaped[key] = typeof value === "string" ? escapeComposeDollar(value) : value;
  }
  return escaped;
}
function databaseEnvironment(slug, database) {
  if (database.kind === "sqlite") {
    return {
      database__client: "sqlite3",
      database__connection__filename: database.path
    };
  }
  validateDatabaseIdentity(slug, database);
  const name = databaseAndUserName(slug);
  return {
    database__client: "mysql",
    database__connection__host: database.host,
    database__connection__port: database.port,
    database__connection__database: name,
    database__connection__user: name,
    // The password is never a parameter of this function — see the module
    // doc comment. `secretsFilePath` closes over it from the caller.
    database__connection__ssl__rejectUnauthorized: false
  };
}
function isScanningRequired(safety) {
  return safety.near || safety.exact;
}
function s3ScanningWrapper(feature, slug) {
  return {
    [`storage__${feature}__adapter`]: SCANNING_STORAGE_ADAPTER,
    [`storage__${feature}__wraps`]: "S3Storage",
    [`storage__${feature}__quarantinePath`]: QUARANTINE_PATH,
    // The scanner's health export. Both keys, identical for all three
    // features: the adapter turns the export on only with both set, and
    // exports one file per process (the first feature to configure wins).
    [`storage__${feature}__metricsTextfilePath`]: METRICS_TEXTFILE_PATH,
    [`storage__${feature}__metricsTenant`]: slug
  };
}
function mediaEnvironment(slug, media, safety, mediaOrigin) {
  const scanningRequired = isScanningRequired(safety);
  const env = {};
  if (media.kind === "gateway") {
    return gatewayMediaEnvironment(slug, media, safety, mediaOrigin);
  }
  if (media.kind === "local") {
    for (const feature of STORAGE_FEATURES) {
      if (scanningRequired) {
        env[`storage__${feature}__adapter`] = SCANNING_STORAGE_ADAPTER;
        env[`storage__${feature}__wraps`] = LOCAL_WRAPPED_ADAPTER[feature];
        env[`storage__${feature}__quarantinePath`] = QUARANTINE_PATH;
      } else {
        env[`storage__${feature}__adapter`] = LOCAL_WRAPPED_ADAPTER[feature];
      }
    }
    env[ALLOW_LOCAL_STORAGE_ENV_VAR] = true;
    if (scanningRequired) {
      Object.assign(env, verdictEnvironment(safety));
    }
    return env;
  }
  validateMediaBucket(slug, media);
  const bucket = mediaBucketName(slug);
  for (const feature of STORAGE_FEATURES) {
    if (scanningRequired) {
      Object.assign(env, s3ScanningWrapper(feature, slug));
      env[`storage__${feature}__wrappedConfig__bucket`] = bucket;
      env[`storage__${feature}__wrappedConfig__region`] = media.region;
      env[`storage__${feature}__wrappedConfig__endpoint`] = media.endpoint;
      env[`storage__${feature}__wrappedConfig__forcePathStyle`] = true;
      env[`storage__${feature}__wrappedConfig__staticFileURLPrefix`] = STATIC_FILE_URL_PREFIX[feature];
      env[`storage__${feature}__wrappedConfig__cdnUrl`] = mediaPublicBaseUrl(media.endpoint, slug);
      env[`storage__${feature}__wrappedConfig__multipartUploadThresholdBytes`] = MULTIPART_UPLOAD_THRESHOLD_BYTES;
      env[`storage__${feature}__wrappedConfig__multipartChunkSizeBytes`] = MULTIPART_CHUNK_SIZE_BYTES;
    } else {
      env[`storage__${feature}__adapter`] = "S3Storage";
      env[`storage__${feature}__bucket`] = bucket;
      env[`storage__${feature}__region`] = media.region;
      env[`storage__${feature}__endpoint`] = media.endpoint;
      env[`storage__${feature}__forcePathStyle`] = true;
      env[`storage__${feature}__staticFileURLPrefix`] = STATIC_FILE_URL_PREFIX[feature];
      env[`storage__${feature}__cdnUrl`] = mediaPublicBaseUrl(media.endpoint, slug);
      env[`storage__${feature}__multipartUploadThresholdBytes`] = MULTIPART_UPLOAD_THRESHOLD_BYTES;
      env[`storage__${feature}__multipartChunkSizeBytes`] = MULTIPART_CHUNK_SIZE_BYTES;
    }
  }
  if (scanningRequired) {
    Object.assign(env, verdictEnvironment(safety));
  }
  return env;
}
function gatewayMediaEnvironment(slug, media, safety, mediaOrigin) {
  validateMediaShard(slug, media);
  validateMediaFolder(slug, media);
  if (mediaOrigin === void 0) {
    throw new Error('tenantEnvironment: a "gateway" descriptor needs zones.mediaOrigin, the cdnUrl Ghost writes into every published post.');
  }
  const cdnUrl = bareHttpsOrigin(mediaOrigin, "zones.mediaOrigin");
  const endpoint = bareHttpsOrigin(media.endpoint, "media.endpoint");
  const scanningRequired = isScanningRequired(safety);
  const env = {};
  for (const feature of STORAGE_FEATURES) {
    const prefix = scanningRequired ? `storage__${feature}__wrappedConfig__` : `storage__${feature}__`;
    if (scanningRequired) {
      Object.assign(env, s3ScanningWrapper(feature, slug));
    } else {
      env[`storage__${feature}__adapter`] = "S3Storage";
    }
    env[`${prefix}bucket`] = media.shard;
    env[`${prefix}region`] = media.region;
    env[`${prefix}endpoint`] = endpoint;
    env[`${prefix}forcePathStyle`] = true;
    env[`${prefix}tenantPrefix`] = media.folder;
    env[`${prefix}staticFileURLPrefix`] = STATIC_FILE_URL_PREFIX[feature];
    env[`${prefix}cdnUrl`] = cdnUrl;
    env[`${prefix}multipartUploadThresholdBytes`] = GATEWAY_MULTIPART_THRESHOLD_BYTES;
    env[`${prefix}multipartChunkSizeBytes`] = MULTIPART_CHUNK_SIZE_BYTES;
  }
  env.NODE_EXTRA_CA_CERTS = GATEWAY_CA_PATH;
  if (scanningRequired) {
    Object.assign(env, verdictEnvironment(safety));
  }
  return env;
}
function transportEnvironment(transport, mail, zones, uid, mailHeld) {
  if (transport.kind === "queue") {
    if (!mail.enabled) {
      return {};
    }
    if (mailHeld) {
      return { mail__transport: "stub" };
    }
    return {
      mail__transport: "SMTP",
      mail__options__host: MAIL_SPOOL_SERVICE,
      mail__options__port: MAIL_SPOOL_SMTP_PORT,
      mail__options__secure: false,
      mail__options__auth__user: credentialDomainOf(mail.identity, zones, uid),
      mail__options__connectionTimeout: MAIL_CONNECTION_TIMEOUT_MILLISECONDS,
      mail__options__greetingTimeout: MAIL_GREETING_TIMEOUT_MILLISECONDS,
      mail__options__socketTimeout: MAIL_SOCKET_TIMEOUT_MILLISECONDS
    };
  }
  return {
    mail__transport: "SMTP",
    mail__options__host: transport.host,
    mail__options__port: transport.port,
    mail__options__secure: false,
    mail__options__auth__user: transport.user
  };
}
function breakGlassEnvironment(breakGlass) {
  if (breakGlass.kind !== "enabled") {
    return {};
  }
  return {
    adapters__sso__active: "BreakGlassSSO",
    adapters__sso__BreakGlassSSO__publicKey: breakGlass.publicKey,
    adapters__sso__BreakGlassSSO__tenant: breakGlass.tenant,
    adapters__sso__BreakGlassSSO__supportIdentity: breakGlass.supportIdentity
  };
}
function bulkMailEnvironment(mail, zones, uid) {
  const env = {
    mail__from: renderSendingAddress(mail.identity, zones)
  };
  if (mail.enabled) {
    env.bulkEmail__mailgun__baseUrl = mail.bulk?.endpoint ?? MAIL_SPOOL_BASE_URL;
    env.bulkEmail__mailgun__domain = mail.bulk?.domain ?? credentialDomainOf(mail.identity, zones, uid);
  }
  return env;
}
function hostLimitsEnvironment(limits) {
  const env = {};
  if (limits.membersCap !== null) {
    env.hostSettings__limits__members__max = limits.membersCap;
  }
  if (limits.staffCap !== null) {
    env.hostSettings__limits__staff__max = limits.staffCap;
  }
  return env;
}
var WIDGET_ASSET_PATH_PREFIX = "/bl-assets";
var OWN_ORIGIN_WIDGETS = {
  portal__url: "portal.min.js",
  sodoSearch__url: "sodo-search.min.js",
  sodoSearch__styles: "sodo-search.min.css",
  announcementBar__url: "announcement-bar.min.js",
  comments__url: "comments-ui.min.js",
  adminToolbar__url: "admin-toolbar.min.js",
  signupForm__url: "signup-form.min.js"
};
var WIDGET_PRIVACY_ENVIRONMENT = {
  client_sentry__disabled: true
};
var THIRD_PARTY_INTEGRATION_OVERRIDES = {
  hostSettings__settingsOverrides__firstpromoter: false,
  hostSettings__settingsOverrides__transistor: false
};
var CODE_INJECTION_OVERRIDES = {
  hostSettings__settingsOverrides__codeinjection_foot: "",
  hostSettings__settingsOverrides__codeinjection_head: ""
};
function codeInjectionEnvironment(codeInjection) {
  if (codeInjection.kind === "managed") {
    return {};
  }
  return { ...CODE_INJECTION_OVERRIDES };
}
function widgetEnvironment(siteUrl, source, blockThirdPartyIntegrations) {
  if (source === "cdn") {
    return {};
  }
  let end = siteUrl.length;
  while (end > 0 && siteUrl.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  const base = siteUrl.slice(0, end);
  const env = {
    ...WIDGET_PRIVACY_ENVIRONMENT,
    ...blockThirdPartyIntegrations ? THIRD_PARTY_INTEGRATION_OVERRIDES : {}
  };
  for (const [key, file] of Object.entries(OWN_ORIGIN_WIDGETS)) {
    env[key] = `${base}${WIDGET_ASSET_PATH_PREFIX}/${file}`;
  }
  return env;
}
function hostStripeEnvironment(kind) {
  return kind === "demo" ? { hostSettings__limits__limitStripeConnect__disabled: true } : {};
}
var DEMO_SIGN_UP_TERMS_HTML = "Only you can log in to your trial site. It sends email to your address and no other, so nobody else can sign up or log in. The site sits behind a passphrase, and anyone you give that to can still read it.";
function demoSignUpTermsEnvironment(kind) {
  if (kind !== "demo") {
    return {};
  }
  return {
    hostSettings__settingsOverrides__portal_signup_terms_html: DEMO_SIGN_UP_TERMS_HTML,
    hostSettings__settingsOverrides__portal_signup_checkbox_required: false
  };
}
function demoIdentityEnvironment(descriptor) {
  if (descriptor.kind !== "demo") {
    return {};
  }
  return { BRANCHLEFT_DEMO_SLUG: descriptor.slug };
}
function analyticsOn(descriptor) {
  return descriptor.analytics?.kind === "on";
}
function analyticsEnvironment(descriptor) {
  if (!analyticsOn(descriptor)) {
    return {};
  }
  const base = descriptor.siteUrl.replace(/\/$/, "");
  return {
    tinybird__tracker__endpoint: `${base}/.ghost/analytics/api/v1/page_hit`,
    tinybird__workspaceId: descriptor.analytics.siteUuid,
    tinybird__stats__endpoint: `${base}/.ghost/analytics`,
    tinybird__stats__endpointBrowser: `${base}/.ghost/analytics`
  };
}
function federationOn(descriptor) {
  return descriptor.activitypub?.kind === "on";
}
function federationEnvironment(descriptor) {
  return federationOn(descriptor) ? {} : { hostSettings__limits__limitSocialWeb__disabled: true };
}
function tenantEnvironment(descriptor, limits, secretsFilePath, zones, widgets = "cdn", blockThirdPartyIntegrations = true, mailHeld = false) {
  const env = {
    url: descriptor.siteUrl,
    ...widgetEnvironment(descriptor.siteUrl, widgets, blockThirdPartyIntegrations),
    ...codeInjectionEnvironment(descriptor.codeInjection),
    ...databaseEnvironment(descriptor.slug, descriptor.database),
    ...mediaEnvironment(descriptor.slug, descriptor.media, descriptor.safety, zones.mediaOrigin),
    ...transportEnvironment(descriptor.transport, descriptor.mail, zones, descriptor.uid, mailHeld),
    ...bulkMailEnvironment(descriptor.mail, zones, descriptor.uid),
    ...hostLimitsEnvironment(descriptor.limits),
    ...analyticsEnvironment(descriptor),
    ...breakGlassEnvironment(descriptor.breakGlass),
    security__allowWebhookInternalIPs: false,
    // The ActivityPub lock: on for every tenant unless the descriptor says
    // `on` (federationEnvironment). Ghost reads it from config only, so it is
    // not part of `hostLimitsEnvironment`.
    ...federationEnvironment(descriptor),
    ...hostStripeEnvironment(descriptor.kind),
    ...demoSignUpTermsEnvironment(descriptor.kind),
    ...demoIdentityEnvironment(descriptor),
    theme__uploadLimits__compressedBytes: limits.themeCompressedBytes,
    theme__uploadLimits__entryUncompressedBytes: limits.themeEntryUncompressedBytes,
    theme__uploadLimits__totalUncompressedBytes: limits.themeTotalUncompressedBytes,
    privacy__useUpdateCheck: false,
    // Ghost fills a member's `avatar_image` with a Gravatar address built from a
    // hash of the member's email unless this is off, so Portal's account page
    // would send every signed-in reader's hash to a third party. Off for every
    // kind of tenant, under both widget sources. See environment.md#gravatar.
    privacy__useGravatar: false,
    // Ghost's set-up route sends its own welcome email unless this is off; the
    // platform sets the owner's password, so no welcome email is wanted for any
    // kind of tenant. Ghost reads it from config only (core/server/auth/setup.js).
    sendWelcomeEmail: false,
    logging__transports: '["stdout"]'
  };
  const escaped = escapeEnvValues(env);
  if (analyticsOn(descriptor)) {
    escaped.tinybird__adminToken = required("analyticsSigningKey", secretsFilePath);
  }
  if (descriptor.database.kind === "mysql") {
    escaped.database__connection__password = required("databasePassword", secretsFilePath);
  }
  if (descriptor.media.kind !== "local") {
    const gateway = descriptor.media.kind === "gateway";
    const scanningRequired = isScanningRequired(descriptor.safety);
    for (const feature of STORAGE_FEATURES) {
      const prefix = scanningRequired ? `storage__${feature}__wrappedConfig__` : `storage__${feature}__`;
      escaped[`${prefix}accessKeyId`] = required(gateway ? "gatewayAccessKeyId" : "s3AccessKeyId", secretsFilePath);
      escaped[`${prefix}secretAccessKey`] = required(gateway ? "gatewaySecretAccessKey" : "s3SecretAccessKey", secretsFilePath);
    }
  }
  if (descriptor.transport.kind === "smtp") {
    escaped.mail__options__auth__pass = required("mailPassword", secretsFilePath);
  } else if (descriptor.mail.enabled) {
    escaped.mail__options__auth__pass = required("bulkEmailApiKey", secretsFilePath);
  }
  if (descriptor.mail.enabled) {
    escaped.bulkEmail__mailgun__apiKey = requiredKey(bulkCredentialKeyOf(descriptor.mail), secretsFilePath);
  }
  return escaped;
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/validate.js
var DESCRIPTOR_KEYS = [
  "version",
  "kind",
  "slug",
  "siteUrl",
  "image",
  "ownerEmail",
  "uid",
  "ports",
  "appHostIp",
  "database",
  "media",
  "transport",
  "mail",
  "hostname",
  "gate",
  "backup",
  "codeInjection",
  "limits",
  "caps",
  "safety",
  "breakGlass",
  "expiresAt",
  "analytics",
  "activitypub",
  "siteTitle"
];
var STACK_DESCRIPTOR_KEYS = DESCRIPTOR_KEYS.filter((key) => key !== "ownerEmail");
function normalizeDomain(value) {
  const withoutTrailingDot = value.endsWith(".") ? value.slice(0, -1) : value;
  return withoutTrailingDot.toLowerCase();
}
function isEqualToOrSubdomainOf(fqdn, domain) {
  const normalizedFqdn = normalizeDomain(fqdn);
  const normalizedDomain = normalizeDomain(domain);
  return normalizedFqdn === normalizedDomain || normalizedFqdn.endsWith(`.${normalizedDomain}`);
}
function isOutsideOwnedDomains(fqdn, ownedDomains) {
  return !ownedDomains.some((domain) => isEqualToOrSubdomainOf(fqdn, domain));
}
var HOSTNAME_LABEL_PATTERN = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
var MAX_FQDN_LENGTH = 253;
var NUMERIC_SHORTHAND_LAST_LABEL = /^(0x[0-9a-f]+|[0-9]+)$/i;
function isWellFormedFqdn(fqdn) {
  if (fqdn.length === 0 || fqdn.length > MAX_FQDN_LENGTH) {
    return false;
  }
  const labels = fqdn.split(".");
  if (labels.length < 2 || !labels.every((label) => HOSTNAME_LABEL_PATTERN.test(label))) {
    return false;
  }
  return !NUMERIC_SHORTHAND_LAST_LABEL.test(labels[labels.length - 1]);
}
function servedHostnameOf(descriptor, zones) {
  if (descriptor.hostname.kind === "ours") {
    if (descriptor.kind === "demo") {
      return null;
    }
    if (!HOSTNAME_LABEL_PATTERN.test(descriptor.hostname.sub)) {
      return null;
    }
    return normalizeDomain(`${descriptor.hostname.sub}.${zones.platformZone}`);
  }
  const fqdn = descriptor.hostname.fqdn;
  if (!isWellFormedFqdn(fqdn)) {
    return null;
  }
  if (!isOutsideOwnedDomains(fqdn, zones.ownedDomains)) {
    return null;
  }
  return normalizeDomain(fqdn);
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/compose.js
var GHOST_CONTAINER_PORT = 2368;
var HEALTHCHECK_FORWARDED_PROTO = "X-Forwarded-Proto: https";
var GHOST_STOP_GRACE_PERIOD = "60s";
var CONTENT_MOUNT_PATH = "/var/lib/ghost/content";
var ADAPTERS_MOUNT_PATH = `${CONTENT_MOUNT_PATH}/adapters`;
var VERDICT_HOST_SERVICE = "verdict-host";
var VERDICT_HOST_ENTRYPOINT = "/opt/branchleft/adapters/scanning-storage/verdict-host/main.js";
var VERDICT_HOST_NETWORK_MODE = "none";
var VERDICT_HOST_STATE_PATH = "/var/lib/verdict-host";
var VERDICT_HOP_VOLUME = "verdict-hop";
var VERDICT_HOP_MOUNT_PATH = "/var/lib/verdict-hop";
var VERDICT_HOP_SOCKET_PATH = `${VERDICT_HOP_MOUNT_PATH}/inbound.sock`;
function hopSubpath(uid) {
  return `slot-${uid}`;
}
var VERDICT_HOST_LIMITS = {
  tmpfsSize: "16m",
  memoryLimit: "192m",
  cpus: "0.5",
  cpuShares: 256,
  pidsLimit: 64,
  nofile: 1024,
  stopGracePeriod: "10s"
};
var DEMO_BIND_ADDRESS = "127.0.0.1";
var COLOURS = ["a", "b"];
function coloursToRender(activeColour) {
  if (activeColour === void 0)
    return COLOURS;
  if (!COLOURS.includes(activeColour)) {
    throw new FieldValidationError("activeColour", `activeColour must be "a" or "b" when given, got ${JSON.stringify(activeColour)}.`);
  }
  return [activeColour];
}
function bindAddress(args) {
  return args.kind === "demo" ? DEMO_BIND_ADDRESS : args.appHostPrivateIp;
}
function ghostService(args, colour, content, adapters, metrics, verdict) {
  const hostPort = colour === "a" ? args.ports.a : args.ports.b;
  const volumes = [`${content}:${CONTENT_MOUNT_PATH}`, `${adapters}:${ADAPTERS_MOUNT_PATH}:ro`];
  if (metrics !== null) {
    volumes.push(`${metrics}:${METRICS_MOUNT_PATH}`);
  }
  if (verdict !== null) {
    volumes.push(`${verdict}:${VERDICT_MOUNT_PATH}:ro`);
  }
  if (args.dataMount) {
    volumes.push(`${args.dataMount.volumeName}:${args.dataMount.path}`);
  }
  return {
    image: "${IMAGE}",
    restart: "unless-stopped",
    stop_grace_period: GHOST_STOP_GRACE_PERIOD,
    // Distinct per tenant, never reused — the one control that separates
    // one tenant's data from another's on a shared host.
    user: `${args.uid}:${args.uid}`,
    init: true,
    read_only: true,
    tmpfs: [`/tmp:rw,noexec,nosuid,nodev,size=${args.limits.tmpfsSize}`],
    cap_drop: ["ALL"],
    security_opt: ["no-new-privileges:true"],
    pids_limit: args.caps.pidsLimit,
    mem_limit: args.limits.memoryLimit,
    memswap_limit: args.limits.memoryLimit,
    cpus: args.caps.cpus,
    cpu_shares: args.caps.cpuShares,
    ulimits: {
      nofile: { soft: args.caps.nofile, hard: args.caps.nofile }
    },
    logging: {
      driver: "json-file",
      options: { "max-size": "10m", "max-file": "3" }
    },
    ports: [`${bindAddress(args)}:${hostPort}:${GHOST_CONTAINER_PORT}`],
    environment: args.environment,
    ...args.mailNetwork ? { networks: ["default", args.mailNetwork] } : {},
    volumes,
    healthcheck: {
      test: [
        "CMD",
        "wget",
        "-q",
        "-O",
        "/dev/null",
        "--header",
        HEALTHCHECK_FORWARDED_PROTO,
        `http://127.0.0.1:${GHOST_CONTAINER_PORT}/`
      ],
      interval: "30s",
      timeout: "5s",
      retries: 3,
      start_period: "60s"
    }
  };
}
function verdictHostService(args, verdict, journal, hopGid) {
  if (hopGid === void 0 || hopGid === null || !Number.isInteger(hopGid) || hopGid < 1) {
    throw new FieldValidationError("verdictHopGid", "verdictHopGid must be the machine's hop group, a whole number of 1 or more, when a verdict volume is rendered.");
  }
  return {
    image: "${IMAGE}",
    restart: "unless-stopped",
    stop_grace_period: VERDICT_HOST_LIMITS.stopGracePeriod,
    // The slot's own uid and gid, the same ones `VERDICT_HOST_SOCKET_UID` and
    // `_GID` name below: the host end refuses to start as any other, and makes
    // its socket as itself. A uid of its own and a group Ghost shares for the
    // socket are the per-slot socket identity's, not this render's.
    user: `${args.uid}:${args.uid}`,
    init: true,
    read_only: true,
    // The machine's hop group, and no other: the sidecar creates its inbound
    // socket in its own hop subpath, and the listener shares this group.
    group_add: [String(hopGid)],
    tmpfs: [`/tmp:rw,noexec,nosuid,nodev,size=${VERDICT_HOST_LIMITS.tmpfsSize}`],
    cap_drop: ["ALL"],
    security_opt: ["no-new-privileges:true"],
    pids_limit: VERDICT_HOST_LIMITS.pidsLimit,
    mem_limit: VERDICT_HOST_LIMITS.memoryLimit,
    memswap_limit: VERDICT_HOST_LIMITS.memoryLimit,
    cpus: VERDICT_HOST_LIMITS.cpus,
    cpu_shares: VERDICT_HOST_LIMITS.cpuShares,
    ulimits: {
      nofile: { soft: VERDICT_HOST_LIMITS.nofile, hard: VERDICT_HOST_LIMITS.nofile }
    },
    logging: {
      driver: "json-file",
      options: { "max-size": "10m", "max-file": "3" }
    },
    // The image's own entrypoint starts Ghost; this one starts the host end.
    entrypoint: ["node", VERDICT_HOST_ENTRYPOINT],
    // The verify key file is the descriptor's, not this render's: the host end
    // refuses to start without it, so it never runs half-configured.
    environment: {
      VERDICT_HOST_SOCKET: VERDICT_SOCKET_PATH,
      VERDICT_HOST_SOCKET_UID: String(args.uid),
      VERDICT_HOST_SOCKET_GID: String(args.uid),
      VERDICT_HOST_INBOUND_SOCKET: VERDICT_HOP_SOCKET_PATH,
      VERDICT_HOST_HOP_GID: String(hopGid),
      VERDICT_HOST_JOURNAL: `${VERDICT_HOST_STATE_PATH}/queue.journal`,
      VERDICT_HOST_METRICS_FILE: `${VERDICT_HOST_STATE_PATH}/verdict-host.prom`
    },
    // No network at all, and no `networks` key beside it: see
    // `VERDICT_HOST_NETWORK_MODE`.
    network_mode: VERDICT_HOST_NETWORK_MODE,
    // Read-write here, read-only in Ghost: the host end creates the socket. The
    // hop mount is this slot's own subpath of the machine's hop volume, and
    // nothing else of it.
    volumes: [
      `${verdict}:${VERDICT_MOUNT_PATH}`,
      `${journal}:${VERDICT_HOST_STATE_PATH}`,
      {
        type: "volume",
        source: VERDICT_HOP_VOLUME,
        target: VERDICT_HOP_MOUNT_PATH,
        volume: { subpath: hopSubpath(args.uid) }
      }
    ],
    healthcheck: {
      test: ["CMD", "test", "-S", VERDICT_SOCKET_PATH],
      interval: "30s",
      timeout: "5s",
      retries: 3,
      start_period: "30s"
    }
  };
}
function composeDocument(args) {
  const content = contentVolumeName(args.slug);
  const adapters = adaptersVolumeName(args.slug);
  const metrics = args.kind === "demo" ? null : metricsVolumeName(args.slug);
  const verdict = args.verdictVolume ?? null;
  const volumes = {
    [content]: { external: true },
    [adapters]: { external: true }
  };
  if (metrics !== null) {
    volumes[metrics] = { external: true };
  }
  const journal = verdict === null ? null : verdictJournalVolumeName(args.slug);
  if (verdict !== null && journal !== null) {
    volumes[verdict] = { external: true };
    volumes[journal] = { external: true };
    volumes[VERDICT_HOP_VOLUME] = { external: true };
  }
  if (args.dataMount) {
    volumes[args.dataMount.volumeName] = { external: true };
  }
  const services = Object.fromEntries(coloursToRender(args.activeColour).map((colour) => [
    `ghost-${colour}`,
    ghostService(args, colour, content, adapters, metrics, verdict)
  ]));
  const networks = {};
  if (args.mailNetwork) {
    networks[args.mailNetwork] = { name: args.mailNetwork, external: true };
  }
  if (verdict !== null && journal !== null) {
    services[VERDICT_HOST_SERVICE] = verdictHostService(args, verdict, journal, args.verdictHopGid);
  }
  return {
    name: stackName(args.slug),
    services,
    ...Object.keys(networks).length > 0 ? { networks } : {},
    // `external: true`: the host-side provisioning step creates and owns
    // these volumes before this stack ever starts — see
    // `infra/tenant/compose.ts`'s own comment on why Compose must never be
    // the thing that first populates one.
    volumes
  };
}
function header(slug) {
  return [
    `# The ${slug} Ghost stack, deployed as \`${stackName(slug)}\` under`,
    `# /opt/branchleft/${stackName(slug)} on an app host.`,
    "#",
    "# Rendered by @branchleft/ghost-platform-render-core. Do not hand-edit on",
    "# the host: every line below is a runtime-isolation control, and a stack",
    "# that omits one still starts, still serves, and silently drops the",
    "# boundary.",
    "#",
    "# `${IMAGE}` is written to /etc/branchleft/<stack>.image.env by",
    "# /usr/local/sbin/branchleft-deploy and is always a digest, never a tag.",
    "# Any `${GHOST_*}` reference comes from /etc/branchleft/<stack>.env,",
    "# which is root-owned 0600 and written by an operator alone."
  ].join("\n");
}
function renderComposeStack(args) {
  const document = composeDocument(args);
  assertRuntimePosture(document, bindAddress(args));
  return `${header(args.slug)}
${toYaml(document)}`;
}
var FORBIDDEN_SERVICE_KEYS = [
  "privileged",
  "cap_add",
  "devices",
  "device_cgroup_rules",
  "network_mode",
  "pid",
  "ipc",
  "userns_mode",
  "cgroup",
  "cgroup_parent",
  "external_links",
  "volumes_from",
  "extends"
];
var FORBIDDEN_SECURITY_OPTS = [
  "seccomp=unconfined",
  "apparmor=unconfined",
  "systempaths=unconfined"
];
var SHELL_SENDS_HEADER = /--header[= ]\s*(['"])X-Forwarded-Proto:\s*https\1/;
function healthProbe(service) {
  const healthcheck = service.healthcheck;
  const test = typeof healthcheck === "object" && healthcheck !== null && !Array.isArray(healthcheck) ? healthcheck.test : void 0;
  if (typeof test === "string") {
    if (test.trim().length === 0)
      return { kind: "missing" };
    return { kind: "ok", sendsHeader: SHELL_SENDS_HEADER.test(test) };
  }
  if (test === void 0)
    return { kind: "missing" };
  if (!Array.isArray(test))
    return { kind: "malformed" };
  if (test.length === 0)
    return { kind: "missing" };
  if (!test.every((element) => typeof element === "string")) {
    return { kind: "malformed" };
  }
  const [form, ...rest] = test;
  if (form === "NONE")
    return { kind: "disabled" };
  if (form === "CMD-SHELL") {
    const command = rest.join(" ");
    if (command.trim().length === 0)
      return { kind: "missing" };
    return { kind: "ok", sendsHeader: SHELL_SENDS_HEADER.test(command) };
  }
  if (form !== "CMD")
    return { kind: "malformed" };
  if (rest.length === 0)
    return { kind: "missing" };
  return {
    kind: "ok",
    sendsHeader: rest.some((element, index) => element === `--header=${HEALTHCHECK_FORWARDED_PROTO}` || element === "--header" && rest[index + 1] === HEALTHCHECK_FORWARDED_PROTO)
  };
}
function assertRuntimePosture(document, expectedBindAddress) {
  if (expectedBindAddress !== "127.0.0.1") {
    validatePrivateIpV4(expectedBindAddress);
  }
  const services = document.services;
  const problems = [];
  for (const [name, service] of Object.entries(services)) {
    const at = (message) => problems.push(`service "${name}": ${message}`);
    for (const key of FORBIDDEN_SERVICE_KEYS) {
      if (key === "network_mode" && name === VERDICT_HOST_SERVICE && service.network_mode === VERDICT_HOST_NETWORK_MODE) {
        continue;
      }
      if (key in service)
        at(`must not set \`${key}\``);
    }
    if (service.read_only !== true)
      at("must set `read_only: true`");
    if (service.init !== true)
      at("must set `init: true`");
    if (typeof service.user !== "string" || !/^\d+:\d+$/.test(service.user)) {
      at('must run as a numeric per-tenant `user: "<uid>:<uid>"`');
    }
    if (!Array.isArray(service.cap_drop) || !service.cap_drop.includes("ALL")) {
      at("must set `cap_drop: [ALL]`");
    }
    const securityOpt = Array.isArray(service.security_opt) ? service.security_opt : [];
    if (!securityOpt.includes("no-new-privileges:true")) {
      at("must set `security_opt: [no-new-privileges:true]`");
    }
    for (const opt of securityOpt) {
      if (typeof opt === "string" && FORBIDDEN_SECURITY_OPTS.includes(opt.toLowerCase())) {
        at(`must not opt out of a shipped default (\`${opt}\`)`);
      }
    }
    if (typeof service.pids_limit !== "number")
      at("must set `pids_limit`");
    if (typeof service.mem_limit !== "string")
      at("must set `mem_limit`");
    if (service.memswap_limit !== service.mem_limit) {
      at("must set `memswap_limit` equal to `mem_limit`, or swap is unbounded");
    }
    if (typeof service.cpus !== "string")
      at("must set `cpus`");
    const grace = service.stop_grace_period;
    if (typeof grace !== "string" || !/^\d+s$/.test(grace)) {
      at("must set `stop_grace_period` to whole seconds, or a stop kills Ghost mid-batch");
    }
    const logging = service.logging;
    const loggingOptions = logging?.options;
    if (!loggingOptions?.["max-size"] || !loggingOptions?.["max-file"]) {
      at("must bound its json-file logs with `max-size` and `max-file`");
    }
    const ports = Array.isArray(service.ports) ? service.ports : [];
    if (name === VERDICT_HOST_SERVICE) {
      if ("ports" in service)
        at("must publish no port: it has no `ports` key at all");
      if ("expose" in service)
        at("must not set `expose`");
    }
    for (const port of ports) {
      const parts = typeof port === "string" ? port.split(":") : [];
      if (parts.length !== 3 || parts[0] !== expectedBindAddress) {
        at(`publishes \`${String(port)}\` \u2014 every port must be <app-host-private-ip>:<host-port>:<container-port>`);
        continue;
      }
      const hostPort = Number(parts[1]);
      if (!/^\d+$/.test(parts[1]) || !Number.isInteger(hostPort)) {
        at(`publishes \`${String(port)}\` \u2014 the host port is not a number`);
      }
    }
    const probe = healthProbe(service);
    if (probe.kind === "missing")
      at("must declare a `healthcheck.test`");
    if (probe.kind === "disabled")
      at("must not disable its healthcheck with `test: [NONE]`");
    if (probe.kind === "malformed") {
      at("declares a `healthcheck.test` that is not a string, `CMD` or `CMD-SHELL` form");
    }
    if (probe.kind === "ok" && !probe.sendsHeader && name !== VERDICT_HOST_SERVICE) {
      at(`must bind \`${HEALTHCHECK_FORWARDED_PROTO}\` to \`--header\` in its healthcheck, or Ghost answers the probe with a 301 to HTTPS that it cannot follow`);
    }
    const volumes = Array.isArray(service.volumes) ? service.volumes : [];
    for (const volume of volumes) {
      if (name === VERDICT_HOST_SERVICE && isOwnHopMount(volume, service))
        continue;
      if (typeof volume !== "string" || volume.startsWith("/") || volume.startsWith(".")) {
        at(`mounts \`${String(volume)}\` \u2014 only named volumes, never a host path`);
      } else if (volume.includes("docker.sock")) {
        at("must never receive the Docker socket");
      }
    }
  }
  checkVerdictHostNetwork(services, problems);
  checkVerdictVolume(document, services, problems);
  checkHopMount(document, services, problems);
  if (problems.length > 0) {
    throw new Error(`render(): rendered stack violates the runtime posture:
- ${problems.join("\n- ")}`);
  }
}
function asRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : void 0;
}
function checkVerdictHostNetwork(services, problems) {
  const sidecar = services[VERDICT_HOST_SERVICE];
  if (sidecar === void 0)
    return;
  const at = (message) => problems.push(`service "${VERDICT_HOST_SERVICE}": ${message}`);
  if (sidecar.network_mode !== VERDICT_HOST_NETWORK_MODE) {
    at(`must set \`network_mode: ${VERDICT_HOST_NETWORK_MODE}\`: any network, \`internal\` or not, leaves the host's own address on the bridge, and with none it joins the default network, which has egress`);
  }
  for (const key of ["networks", "links", "dns", "dns_search", "extra_hosts", "mac_address"]) {
    if (key in sidecar)
      at(`must not set \`${key}\`: it has no network`);
  }
}
function isOwnHopMount(volume, service) {
  const mount = asRecord(volume);
  const subpath = asRecord(mount?.volume);
  const user = typeof service.user === "string" ? service.user.split(":")[0] : void 0;
  return mount !== void 0 && subpath !== void 0 && user !== void 0 && Object.keys(mount).sort().join(",") === "source,target,type,volume" && mount.type === "volume" && mount.source === VERDICT_HOP_VOLUME && mount.target === VERDICT_HOP_MOUNT_PATH && Object.keys(subpath).join(",") === "subpath" && subpath.subpath === hopSubpath(user);
}
function checkHopMount(document, services, problems) {
  const sidecar = services[VERDICT_HOST_SERVICE];
  for (const [name, service] of Object.entries(services)) {
    if (name === VERDICT_HOST_SERVICE)
      continue;
    if ("group_add" in service) {
      problems.push(`service "${name}": must not set \`group_add\`: only the verdict host end has a hop group`);
    }
    const volumes2 = Array.isArray(service.volumes) ? service.volumes : [];
    for (const volume of volumes2) {
      const mount = mountOf(volume);
      if (mount === null)
        continue;
      if (mount.source === VERDICT_HOP_VOLUME || normalisedMountPath(mount.target).startsWith(VERDICT_HOP_MOUNT_PATH)) {
        problems.push(`service "${name}": must not mount the verdict hop volume: only the verdict host end does`);
      }
    }
  }
  if (sidecar === void 0) {
    if (asRecord(document.volumes)?.[VERDICT_HOP_VOLUME] !== void 0) {
      problems.push(`volume "${VERDICT_HOP_VOLUME}": declared with no \`${VERDICT_HOST_SERVICE}\` service to use it`);
    }
    return;
  }
  const at = (message) => problems.push(`service "${VERDICT_HOST_SERVICE}": ${message}`);
  const environment = asRecord(sidecar.environment);
  const hopGid = environment?.VERDICT_HOST_HOP_GID;
  if (typeof hopGid !== "string") {
    at("must be given its hop group as `VERDICT_HOST_HOP_GID`");
  } else if (JSON.stringify(sidecar.group_add) !== JSON.stringify([hopGid])) {
    at("must have `group_add` set to exactly its hop group, and no other group");
  }
  if (environment?.VERDICT_HOST_INBOUND_SOCKET !== VERDICT_HOP_SOCKET_PATH) {
    at(`must be given its inbound socket as \`VERDICT_HOST_INBOUND_SOCKET=${VERDICT_HOP_SOCKET_PATH}\``);
  }
  const volumes = Array.isArray(sidecar.volumes) ? sidecar.volumes : [];
  const hopMounts = volumes.filter((volume) => mountOf(volume)?.source === VERDICT_HOP_VOLUME);
  if (hopMounts.length !== 1 || !isOwnHopMount(hopMounts[0], sidecar)) {
    at("must mount the hop volume exactly once, at its own subpath and nothing else of it");
  }
}
var VERDICT_VOLUME_SOURCE = /^ghost-.+-verdict(-journal)?$/;
function mountOf(volume) {
  if (typeof volume === "string") {
    const [source, target, options] = volume.split(":");
    if (target === void 0)
      return null;
    return { source, target, readOnly: (options ?? "").split(",").includes("ro") };
  }
  const long = asRecord(volume);
  if (long === void 0 || typeof long.target !== "string")
    return null;
  return {
    source: typeof long.source === "string" ? long.source : void 0,
    target: long.target,
    readOnly: long.read_only === true
  };
}
function normalisedMountPath(target) {
  const parts = [];
  for (const segment of target.split("/")) {
    if (segment === "" || segment === ".")
      continue;
    if (segment === "..")
      parts.pop();
    else
      parts.push(segment);
  }
  return `/${parts.join("/")}`;
}
function checkVerdictVolume(document, services, problems) {
  const hasSidecar = services[VERDICT_HOST_SERVICE] !== void 0;
  const topLevel = asRecord(document.volumes) ?? {};
  const resolvedName = (source) => {
    if (source === void 0)
      return void 0;
    const declared = asRecord(topLevel[source]);
    return typeof declared?.name === "string" ? declared.name : void 0;
  };
  for (const [name, service] of Object.entries(services)) {
    if (name === VERDICT_HOST_SERVICE)
      continue;
    const volumes = Array.isArray(service.volumes) ? service.volumes : [];
    for (const volume of volumes) {
      const mount = mountOf(volume);
      if (mount === null)
        continue;
      const sources = [mount.source, resolvedName(mount.source)];
      const isVerdict = normalisedMountPath(mount.target) === VERDICT_MOUNT_PATH || sources.some((source) => source !== void 0 && VERDICT_VOLUME_SOURCE.test(source));
      if (!isVerdict)
        continue;
      if (!hasSidecar) {
        problems.push(`service "${name}": mounts the verdict volume at \`${mount.target}\` but no \`${VERDICT_HOST_SERVICE}\` service makes the socket`);
      } else if (!mount.readOnly) {
        problems.push(`service "${name}": must mount the verdict volume read-only, or it may replace the socket`);
      }
    }
  }
  if (!hasSidecar) {
    for (const key of Object.keys(asRecord(document.volumes) ?? {})) {
      if (VERDICT_VOLUME_SOURCE.test(key)) {
        problems.push(`volume "${key}": a verdict volume is declared but no \`${VERDICT_HOST_SERVICE}\` service uses it`);
      }
    }
  }
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/payments-origins.json
var payments_origins_default = {
  generatedBy: "csp/derive/derive-payment-origins.mjs",
  origins: {
    "script-src": ["https://js.stripe.com"],
    "frame-src": ["https://js.stripe.com"],
    "connect-src": []
  }
};

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/edge.js
var THEME_CSP_UNAVAILABLE = { kind: "unavailable" };
var PAYMENTS_CSP_NONE = { kind: "none" };
var PAYMENT_DIRECTIVES = ["script-src", "frame-src", "connect-src"];
var PAYMENT_ORIGIN_PATTERN = /^https:\/\/([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*(stripe\.com|stripe\.network)$/;
function validatePaymentOrigin(value, field = "paymentOrigin") {
  assertString(value, field);
  if (!PAYMENT_ORIGIN_PATTERN.test(value)) {
    throw new FieldValidationError(field, `${field} "${value}" must be a bare https origin on stripe.com or stripe.network (scheme and host only: no wildcard, port, path or CSP syntax).`);
  }
  return value;
}
function stripeOrigins(source = payments_origins_default.origins) {
  const out = {};
  for (const directive of PAYMENT_DIRECTIVES) {
    const list = source[directive] ?? [];
    out[directive] = list.map((origin) => validatePaymentOrigin(origin, `payments.${directive}`));
  }
  return out;
}
function edgeGate(gate) {
  if (gate.kind === "passphrase") {
    return { kind: "passphrase", argon2idHash: gate.argon2idHash };
  }
  return { kind: "none" };
}
function contentSecurityPolicy(themeCsp, payments) {
  const stripe = payments.kind === "stripe" ? stripeOrigins() : null;
  const withStripe = (directive, base) => stripe === null || stripe[directive].length === 0 ? base : `${base} ${stripe[directive].join(" ")}`;
  const scriptSrc = withStripe("script-src", themeCsp.kind === "computed" && themeCsp.hashes.length > 0 ? `script-src 'self' ${themeCsp.hashes.map((hash) => `'${hash}'`).join(" ")}` : "script-src 'self'");
  const extra = ["frame-src", "connect-src"].filter((directive) => stripe !== null && stripe[directive].length > 0).map((directive) => withStripe(directive, `${directive} 'self'`));
  const value = [
    "default-src 'self'",
    "img-src 'self' data: https:",
    "style-src 'self' 'unsafe-inline'",
    scriptSrc,
    ...extra,
    "frame-ancestors 'self'"
  ].join("; ");
  return { value, mode: themeCsp.kind === "computed" ? "enforcing" : "report-only" };
}
function renderEdgeSiteBlock(descriptor, zones, limits, themeCsp = THEME_CSP_UNAVAILABLE, payments = PAYMENTS_CSP_NONE) {
  const csp = contentSecurityPolicy(themeCsp, payments);
  return {
    displayHostname: new URL(descriptor.siteUrl).host,
    admittedHostname: servedHostnameOf(descriptor, zones),
    gate: edgeGate(descriptor.gate),
    requestBodyMaxSize: limits.edgeRequestBodyMaxSize,
    contentSecurityPolicy: csp.value,
    contentSecurityPolicyMode: csp.mode
  };
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/identity.js
function databaseIdentity(slug, database) {
  return database.kind === "mysql" ? databaseAndUserName(slug) : null;
}
function mediaIdentity(slug, media) {
  if (media.kind === "local")
    return { mediaBucket: null };
  if (media.kind === "gateway") {
    validateMediaShard(slug, media);
    validateMediaFolder(slug, media);
    return { mediaBucket: media.shard, mediaFolder: media.folder };
  }
  validateMediaBucket(slug, media);
  return { mediaBucket: mediaBucketName(slug) };
}
function renderIdentity(descriptor) {
  return {
    slug: descriptor.slug,
    uid: descriptor.uid,
    stackName: stackName(descriptor.slug),
    contentVolume: contentVolumeName(descriptor.slug),
    adaptersVolume: adaptersVolumeName(descriptor.slug),
    appHostPrivateIp: descriptor.appHostIp,
    databaseName: databaseIdentity(descriptor.slug, descriptor.database),
    ...mediaIdentity(descriptor.slug, descriptor.media)
  };
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/settings.js
var CODE_INJECTION_EXPLAINER = "ALL_CAPS_PLACEHOLDER: code injection explainer copy";
var FOOTER_CREDIT_SEGMENTS = [
  { text: "Published on " },
  { text: "PublicPress", url: "https://publicpress.co.uk/" },
  { text: ". Powered by " },
  { text: "Ghost", url: "https://ghost.org" },
  { text: "." }
];
function codeInjectionSettings(codeInjection) {
  if (codeInjection.kind === "managed") {
    return { codeinjection_head: codeInjection.head, codeinjection_foot: codeInjection.foot };
  }
  return { codeinjection_head: "", codeinjection_foot: "" };
}
function renderSettings(descriptor, zones) {
  return {
    ...codeInjectionSettings(descriptor.codeInjection),
    codeInjectionExplainer: CODE_INJECTION_EXPLAINER,
    footerCredit: { segments: FOOTER_CREDIT_SEGMENTS, keepGhostCredit: false },
    members_support_address: renderSendingAddress(descriptor.mail.identity, zones),
    heading_font: "",
    body_font: "",
    social_web: federationOn(descriptor)
  };
}

// node_modules/.pnpm/@branchleft+ghost-platform-render-core@0.16.0/node_modules/@branchleft/ghost-platform-render-core/dist/render.js
var SECRETS_ENV_MODE = 384;
var REQUIRED_SECRET_KEYS = {
  sqlite: [],
  mysql: [SECRET_ENV_KEYS.databasePassword]
};
function requiredSecretKeys(descriptor) {
  const keys = [...REQUIRED_SECRET_KEYS[descriptor.database.kind]];
  if (descriptor.media.kind === "s3") {
    keys.push(SECRET_ENV_KEYS.s3AccessKeyId, SECRET_ENV_KEYS.s3SecretAccessKey);
  } else if (descriptor.media.kind === "gateway") {
    keys.push(SECRET_ENV_KEYS.gatewayAccessKeyId, SECRET_ENV_KEYS.gatewaySecretAccessKey);
  }
  if (descriptor.transport.kind === "smtp") {
    keys.push(SECRET_ENV_KEYS.mailPassword);
  }
  if (descriptor.mail.enabled) {
    keys.push(bulkCredentialKeyOf(descriptor.mail));
  }
  if (descriptor.kind === "tenant") {
    keys.push(SECRET_ENV_KEYS.ownerEmail);
  }
  if (descriptor.analytics?.kind === "on") {
    keys.push(SECRET_ENV_KEYS.analyticsSigningKey);
  }
  return keys;
}
function renderSecretsTemplate(descriptor) {
  const path = secretsEnvPath(descriptor.slug);
  const keys = requiredSecretKeys(descriptor);
  const lines = [
    `# Secrets for the ${descriptor.slug} Ghost stack, at ${path}.`,
    "# Root-owned, mode 0600. Written by app/provision/render_tenant_secrets.py on the host;",
    "# no other path may rewrite this file. render() names the keys this tenant needs below \u2014",
    "# it never has a value to put here."
  ];
  if (descriptor.analytics?.kind === "on") {
    lines.push(`# Analytics signing key: one random 32-byte key for this tenant only. The same value is`, `# also written by the same step to the query listener's key file, named by the site`, `# identifier: /etc/ghost-analytics/keys/${descriptor.analytics.siteUuid}.key.`);
  }
  if (keys.length === 0) {
    lines.push("# This tenant needs no secret: sqlite + local media + queue transport.");
  } else {
    for (const key of keys) {
      lines.push(`${key}=`);
    }
  }
  return `${lines.join("\n")}
`;
}
var CONTROL_CHARACTER = /[\u0000-\u001f\u007f-\u009f]/;
function renderImageEnv(descriptor) {
  if (CONTROL_CHARACTER.test(descriptor.image)) {
    throw new FieldValidationError("image", "image must not contain a control character \u2014 a trailing newline would start a second EnvironmentFile variable.");
  }
  return `IMAGE=${descriptor.image}
`;
}
function shellQuote(value) {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}
function renderProvisionScript(descriptor) {
  const lines = ["#!/bin/sh", "set -eu"];
  if (descriptor.kind === "demo") {
    lines.push(`# ${descriptor.slug}'s slot data directory is host-provisioned once, at demo-host`, "# build time (LLD-2 \xA701) -- there is nothing for this script to do per recycle.");
  } else {
    lines.push(`# Provisions ${descriptor.slug}'s three named volumes before ${stackName(descriptor.slug)}'s`, "# unit is enabled. Idempotent; safe to re-run.", `/root/platform-provision/provision_tenant_volume.py --uid ${shellQuote(String(descriptor.uid))} ${shellQuote(descriptor.slug)}`);
  }
  return `${lines.join("\n")}
`;
}
function renderJson(value) {
  return `${JSON.stringify(value, null, 2)}
`;
}
function dirname(path) {
  const lastSlash = path.lastIndexOf("/");
  return lastSlash <= 0 ? "/" : path.slice(0, lastSlash);
}
function demoDataMount(descriptor) {
  if (descriptor.database.kind !== "sqlite" || descriptor.media.kind !== "local") {
    return null;
  }
  const dataDir = dirname(descriptor.database.path);
  if (descriptor.media.path !== dataDir && !descriptor.media.path.startsWith(`${dataDir}/`)) {
    throw new FieldValidationError("media.path", `media.path "${descriptor.media.path}" must be database.path's own parent directory ("${dataDir}") or a subdirectory of it \u2014 a demo mounts one host-provisioned directory for both, per LLD-2 \xA701's "one directory".`);
  }
  return { volumeName: `ghost-demo-${descriptor.uid}-data`, path: dataDir };
}
function assertAllocationShape(descriptor) {
  validateTenantUid(descriptor.uid);
  validatePort(descriptor.ports.a, "ports.a");
  validatePort(descriptor.ports.b, "ports.b");
  validatePort(descriptor.ports.health, "ports.health");
  validatePrivateIpV4(descriptor.appHostIp);
  validateSlug(descriptor.slug);
  validateSlugAvailability(descriptor.slug);
  validateDigestPinnedRef(descriptor.image);
}
function render(descriptor, zones, themeCsp = THEME_CSP_UNAVAILABLE, options = {}) {
  assertAllocationShape(descriptor);
  const dataMount = demoDataMount(descriptor);
  const limits = uploadLimits();
  const environment = tenantEnvironment(descriptor, limits, secretsEnvPath(descriptor.slug), zones, options.widgets, options.blockThirdPartyIntegrations, options.mailHeld ?? false);
  const compose = renderComposeStack({
    kind: descriptor.kind,
    slug: descriptor.slug,
    uid: descriptor.uid,
    appHostPrivateIp: descriptor.appHostIp,
    ports: descriptor.ports,
    environment,
    limits,
    caps: descriptor.caps,
    dataMount,
    mailNetwork: descriptor.mail.enabled ? mailSpoolNetworkName(descriptor.uid) : null,
    verdictVolume: descriptor.safety.verdictSource === "production" ? verdictVolumeName(descriptor.slug) : null,
    verdictHopGid: descriptor.safety.verdictSource === "production" ? options.verdictHopGid ?? null : null,
    ...options.activeColour === void 0 ? {} : { activeColour: options.activeColour }
  });
  const edge = renderEdgeSiteBlock(descriptor, zones, limits, themeCsp, options.payments);
  const settings = renderSettings(descriptor, zones);
  const identity = renderIdentity(descriptor);
  return [
    { path: "compose.yml", content: compose, mode: 420 },
    { path: "secrets.env", content: renderSecretsTemplate(descriptor), mode: SECRETS_ENV_MODE },
    { path: "image.env", content: renderImageEnv(descriptor), mode: 420 },
    { path: "provision.sh", content: renderProvisionScript(descriptor), mode: 448 },
    { path: "edge.json", content: renderJson(edge), mode: 420 },
    { path: "ghost-settings.json", content: renderJson(settings), mode: 420 },
    { path: "identity.json", content: renderJson(identity), mode: 420 }
  ];
}

// dist/config.js
function requireEnv(env, name) {
  const value = env[name];
  if (!value)
    throw new Error(`Missing required environment variable ${name}`);
  return value;
}
function zonesFromEnv(env) {
  const breakGlassImages = (env.BROKER_BREAK_GLASS_IMAGES ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return {
    demoZone: requireEnv(env, "BROKER_DEMO_ZONE"),
    platformZone: requireEnv(env, "BROKER_PLATFORM_ZONE"),
    ownedDomains: requireEnv(env, "BROKER_OWNED_DOMAINS").split(",").map((s) => s.trim()).filter(Boolean),
    demoMailDomain: requireEnv(env, "BROKER_DEMO_MAIL_DOMAIN"),
    ...breakGlassImages.length > 0 && { imagesWithBreakGlassAdapter: breakGlassImages }
  };
}

// dist/plugins/renderCorePlugin.js
var renderer = {
  real: true,
  async render(descriptor) {
    return render(descriptor, zonesFromEnv(process.env));
  }
};
var renderCorePlugin_default = renderer;
export {
  renderCorePlugin_default as default
};
