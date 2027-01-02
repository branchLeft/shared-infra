// dist/listedImagePushCli.js
import { readFileSync as readFileSync2, realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

// dist/controlPlaneImagePush.js
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { createReadStream } from "node:fs";
import { stat as stat2 } from "node:fs/promises";
import { promisify } from "node:util";

// dist/controlPlanePush.js
import { stat } from "node:fs/promises";
import { randomBytes } from "node:crypto";

// dist/generated/core/bodySerializer.gen.js
var jsonBodySerializer = {
  bodySerializer: (body) => JSON.stringify(body, (_key, value) => typeof value === "bigint" ? value.toString() : value)
};

// dist/generated/core/params.gen.js
var extraPrefixesMap = {
  $body_: "body",
  $headers_: "headers",
  $path_: "path",
  $query_: "query"
};
var extraPrefixes = Object.entries(extraPrefixesMap);

// dist/generated/core/serverSentEvents.gen.js
function createSseClient({ onRequest, onSseError, onSseEvent, responseTransformer, responseValidator, sseDefaultRetryDelay, sseMaxRetryAttempts, sseMaxRetryDelay, sseSleepFn, url, ...options }) {
  let lastEventId;
  const sleep = sseSleepFn ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const createStream = async function* () {
    let retryDelay = sseDefaultRetryDelay ?? 3e3;
    let attempt = 0;
    const signal = options.signal ?? new AbortController().signal;
    while (true) {
      if (signal.aborted)
        break;
      attempt++;
      const headers = options.headers instanceof Headers ? options.headers : new Headers(options.headers);
      if (lastEventId !== void 0) {
        headers.set("Last-Event-ID", lastEventId);
      }
      try {
        const requestInit = {
          redirect: "follow",
          ...options,
          body: options.serializedBody,
          headers,
          signal
        };
        let request = new Request(url, requestInit);
        if (onRequest) {
          request = await onRequest(url, requestInit);
        }
        const _fetch = options.fetch ?? globalThis.fetch;
        const response = await _fetch(request);
        if (!response.ok)
          throw new Error(`SSE failed: ${response.status} ${response.statusText}`);
        if (!response.body)
          throw new Error("No body in SSE response");
        const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
        let buffer = "";
        const abortHandler = () => {
          try {
            reader.cancel();
          } catch {
          }
        };
        signal.addEventListener("abort", abortHandler);
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done)
              break;
            buffer += value;
            buffer = buffer.replace(/\r\n?/g, "\n");
            const chunks = buffer.split("\n\n");
            buffer = chunks.pop() ?? "";
            for (const chunk of chunks) {
              const lines = chunk.split("\n");
              const dataLines = [];
              let eventName;
              for (const line of lines) {
                if (line.startsWith("data:")) {
                  dataLines.push(line.replace(/^data:\s*/, ""));
                } else if (line.startsWith("event:")) {
                  eventName = line.replace(/^event:\s*/, "");
                } else if (line.startsWith("id:")) {
                  lastEventId = line.replace(/^id:\s*/, "");
                } else if (line.startsWith("retry:")) {
                  const parsed = Number.parseInt(line.replace(/^retry:\s*/, ""), 10);
                  if (!Number.isNaN(parsed)) {
                    retryDelay = parsed;
                  }
                }
              }
              let data;
              let parsedJson = false;
              if (dataLines.length) {
                const rawData = dataLines.join("\n");
                try {
                  data = JSON.parse(rawData);
                  parsedJson = true;
                } catch {
                  data = rawData;
                }
              }
              if (parsedJson) {
                if (responseValidator) {
                  await responseValidator(data);
                }
                if (responseTransformer) {
                  data = await responseTransformer(data);
                }
              }
              onSseEvent?.({
                data,
                event: eventName,
                id: lastEventId,
                retry: retryDelay
              });
              if (dataLines.length) {
                yield data;
              }
            }
          }
        } finally {
          signal.removeEventListener("abort", abortHandler);
          reader.releaseLock();
        }
        break;
      } catch (error) {
        onSseError?.(error);
        if (sseMaxRetryAttempts !== void 0 && attempt >= sseMaxRetryAttempts) {
          break;
        }
        const backoff = Math.min(retryDelay * 2 ** (attempt - 1), sseMaxRetryDelay ?? 3e4);
        await sleep(backoff);
      }
    }
  };
  const stream = createStream();
  return { stream };
}

// dist/generated/core/pathSerializer.gen.js
var separatorArrayExplode = (style) => {
  switch (style) {
    case "label":
      return ".";
    case "matrix":
      return ";";
    case "simple":
      return ",";
    default:
      return "&";
  }
};
var separatorArrayNoExplode = (style) => {
  switch (style) {
    case "form":
      return ",";
    case "pipeDelimited":
      return "|";
    case "spaceDelimited":
      return "%20";
    default:
      return ",";
  }
};
var separatorObjectExplode = (style) => {
  switch (style) {
    case "label":
      return ".";
    case "matrix":
      return ";";
    case "simple":
      return ",";
    default:
      return "&";
  }
};
var serializeArrayParam = ({ allowReserved, explode, name, style, value }) => {
  if (!explode) {
    const joinedValues2 = (allowReserved ? value : value.map((v) => encodeURIComponent(v))).join(separatorArrayNoExplode(style));
    switch (style) {
      case "label":
        return `.${joinedValues2}`;
      case "matrix":
        return `;${name}=${joinedValues2}`;
      case "simple":
        return joinedValues2;
      default:
        return `${name}=${joinedValues2}`;
    }
  }
  const separator = separatorArrayExplode(style);
  const joinedValues = value.map((v) => {
    if (style === "label" || style === "simple") {
      return allowReserved ? v : encodeURIComponent(v);
    }
    return serializePrimitiveParam({
      allowReserved,
      name,
      value: v
    });
  }).join(separator);
  return style === "label" || style === "matrix" ? separator + joinedValues : joinedValues;
};
var serializePrimitiveParam = ({ allowReserved, name, value }) => {
  if (value === void 0 || value === null) {
    return "";
  }
  if (typeof value === "object") {
    throw new Error("Deeply-nested arrays/objects aren\u2019t supported. Provide your own `querySerializer()` to handle these.");
  }
  return `${name}=${allowReserved ? value : encodeURIComponent(value)}`;
};
var serializeObjectParam = ({ allowReserved, explode, name, style, value, valueOnly }) => {
  if (value instanceof Date) {
    return valueOnly ? value.toISOString() : `${name}=${value.toISOString()}`;
  }
  if (style !== "deepObject" && !explode) {
    let values = [];
    Object.entries(value).forEach(([key, v]) => {
      values = [...values, key, allowReserved ? v : encodeURIComponent(v)];
    });
    const joinedValues2 = values.join(",");
    switch (style) {
      case "form":
        return `${name}=${joinedValues2}`;
      case "label":
        return `.${joinedValues2}`;
      case "matrix":
        return `;${name}=${joinedValues2}`;
      default:
        return joinedValues2;
    }
  }
  const separator = separatorObjectExplode(style);
  const joinedValues = Object.entries(value).map(([key, v]) => serializePrimitiveParam({
    allowReserved,
    name: style === "deepObject" ? `${name}[${key}]` : key,
    value: v
  })).join(separator);
  return style === "label" || style === "matrix" ? separator + joinedValues : joinedValues;
};

// dist/generated/core/utils.gen.js
var PATH_PARAM_RE = /\{[^{}]+\}/g;
var defaultPathSerializer = ({ path, url: _url }) => {
  let url = _url;
  const matches = _url.match(PATH_PARAM_RE);
  if (matches) {
    for (const match of matches) {
      let explode = false;
      let name = match.substring(1, match.length - 1);
      let style = "simple";
      if (name.endsWith("*")) {
        explode = true;
        name = name.substring(0, name.length - 1);
      }
      if (name.startsWith(".")) {
        name = name.substring(1);
        style = "label";
      } else if (name.startsWith(";")) {
        name = name.substring(1);
        style = "matrix";
      }
      const value = path[name];
      if (value === void 0 || value === null) {
        continue;
      }
      if (Array.isArray(value)) {
        url = url.replace(match, serializeArrayParam({ explode, name, style, value }));
        continue;
      }
      if (typeof value === "object") {
        url = url.replace(match, serializeObjectParam({
          explode,
          name,
          style,
          value,
          valueOnly: true
        }));
        continue;
      }
      if (style === "matrix") {
        url = url.replace(match, `;${serializePrimitiveParam({
          name,
          value
        })}`);
        continue;
      }
      const replaceValue = encodeURIComponent(style === "label" ? `.${value}` : value);
      url = url.replace(match, replaceValue);
    }
  }
  return url;
};
var getUrl = ({ baseUrl, path, query, querySerializer, url: _url }) => {
  const pathUrl = _url.startsWith("/") ? _url : `/${_url}`;
  let url = (baseUrl ?? "") + pathUrl;
  if (path) {
    url = defaultPathSerializer({ path, url });
  }
  let search = query ? querySerializer(query) : "";
  if (search.startsWith("?")) {
    search = search.substring(1);
  }
  if (search) {
    url += `?${search}`;
  }
  return url;
};
function getValidRequestBody(options) {
  const hasBody = options.body !== void 0;
  const isSerializedBody = hasBody && options.bodySerializer;
  if (isSerializedBody) {
    if ("serializedBody" in options) {
      const hasSerializedBody = options.serializedBody !== void 0 && options.serializedBody !== "";
      return hasSerializedBody ? options.serializedBody : null;
    }
    return options.body !== "" ? options.body : null;
  }
  if (hasBody) {
    return options.body;
  }
  return void 0;
}

// dist/generated/core/auth.gen.js
var getAuthToken = async (auth, callback) => {
  const token = typeof callback === "function" ? await callback(auth) : callback;
  if (!token) {
    return;
  }
  if (auth.scheme === "bearer") {
    return `Bearer ${token}`;
  }
  if (auth.scheme === "basic") {
    return `Basic ${btoa(token)}`;
  }
  return token;
};

// dist/generated/client/utils.gen.js
var createQuerySerializer = ({ parameters = {}, ...args } = {}) => {
  const querySerializer = (queryParams) => {
    const search = [];
    if (queryParams && typeof queryParams === "object") {
      for (const name in queryParams) {
        const value = queryParams[name];
        if (value === void 0 || value === null) {
          continue;
        }
        const options = parameters[name] || args;
        if (Array.isArray(value)) {
          const serializedArray = serializeArrayParam({
            allowReserved: options.allowReserved,
            explode: true,
            name,
            style: "form",
            value,
            ...options.array
          });
          if (serializedArray)
            search.push(serializedArray);
        } else if (typeof value === "object") {
          const serializedObject = serializeObjectParam({
            allowReserved: options.allowReserved,
            explode: true,
            name,
            style: "deepObject",
            value,
            ...options.object
          });
          if (serializedObject)
            search.push(serializedObject);
        } else {
          const serializedPrimitive = serializePrimitiveParam({
            allowReserved: options.allowReserved,
            name,
            value
          });
          if (serializedPrimitive)
            search.push(serializedPrimitive);
        }
      }
    }
    return search.join("&");
  };
  return querySerializer;
};
var getParseAs = (contentType) => {
  if (!contentType) {
    return "stream";
  }
  const cleanContent = contentType.split(";")[0]?.trim();
  if (!cleanContent) {
    return;
  }
  if (cleanContent.startsWith("application/json") || cleanContent.endsWith("+json")) {
    return "json";
  }
  if (cleanContent === "multipart/form-data") {
    return "formData";
  }
  if (["application/", "audio/", "image/", "video/"].some((type) => cleanContent.startsWith(type))) {
    return "blob";
  }
  if (cleanContent.startsWith("text/")) {
    return "text";
  }
  return;
};
var checkForExistence = (options, name) => {
  if (!name) {
    return false;
  }
  if (options.headers.has(name) || options.query?.[name] || options.headers.get("Cookie")?.includes(`${name}=`)) {
    return true;
  }
  return false;
};
async function setAuthParams(options) {
  for (const auth of options.security ?? []) {
    if (checkForExistence(options, auth.name)) {
      continue;
    }
    const token = await getAuthToken(auth, options.auth);
    if (!token) {
      continue;
    }
    const name = auth.name ?? "Authorization";
    switch (auth.in) {
      case "query":
        if (!options.query) {
          options.query = {};
        }
        options.query[name] = token;
        break;
      case "cookie":
        options.headers.append("Cookie", `${name}=${token}`);
        break;
      case "header":
      default:
        options.headers.set(name, token);
        break;
    }
  }
}
var buildUrl = (options) => getUrl({
  baseUrl: options.baseUrl,
  path: options.path,
  query: options.query,
  querySerializer: typeof options.querySerializer === "function" ? options.querySerializer : createQuerySerializer(options.querySerializer),
  url: options.url
});
var mergeConfigs = (a, b) => {
  const config = { ...a, ...b };
  if (config.baseUrl?.endsWith("/")) {
    config.baseUrl = config.baseUrl.substring(0, config.baseUrl.length - 1);
  }
  config.headers = mergeHeaders(a.headers, b.headers);
  return config;
};
var headersEntries = (headers) => {
  const entries = [];
  headers.forEach((value, key) => {
    entries.push([key, value]);
  });
  return entries;
};
var mergeHeaders = (...headers) => {
  const mergedHeaders = new Headers();
  for (const header of headers) {
    if (!header) {
      continue;
    }
    const iterator = header instanceof Headers ? headersEntries(header) : Object.entries(header);
    for (const [key, value] of iterator) {
      if (value === null) {
        mergedHeaders.delete(key);
      } else if (Array.isArray(value)) {
        for (const v of value) {
          mergedHeaders.append(key, v);
        }
      } else if (value !== void 0) {
        mergedHeaders.set(key, typeof value === "object" ? JSON.stringify(value) : value);
      }
    }
  }
  return mergedHeaders;
};
var Interceptors = class {
  fns = [];
  clear() {
    this.fns = [];
  }
  eject(id) {
    const index = this.getInterceptorIndex(id);
    if (this.fns[index]) {
      this.fns[index] = null;
    }
  }
  exists(id) {
    const index = this.getInterceptorIndex(id);
    return Boolean(this.fns[index]);
  }
  getInterceptorIndex(id) {
    if (typeof id === "number") {
      return this.fns[id] ? id : -1;
    }
    return this.fns.indexOf(id);
  }
  update(id, fn) {
    const index = this.getInterceptorIndex(id);
    if (this.fns[index]) {
      this.fns[index] = fn;
      return id;
    }
    return false;
  }
  use(fn) {
    this.fns.push(fn);
    return this.fns.length - 1;
  }
};
var createInterceptors = () => ({
  error: new Interceptors(),
  request: new Interceptors(),
  response: new Interceptors()
});
var defaultQuerySerializer = createQuerySerializer({
  allowReserved: false,
  array: {
    explode: true,
    style: "form"
  },
  object: {
    explode: true,
    style: "deepObject"
  }
});
var defaultHeaders = {
  "Content-Type": "application/json"
};
var createConfig = (override = {}) => ({
  ...jsonBodySerializer,
  headers: defaultHeaders,
  parseAs: "auto",
  querySerializer: defaultQuerySerializer,
  ...override
});

// dist/generated/client/client.gen.js
var createClient = (config = {}) => {
  let _config = mergeConfigs(createConfig(), config);
  const getConfig = () => ({ ..._config });
  const setConfig = (config2) => {
    _config = mergeConfigs(_config, config2);
    return getConfig();
  };
  const interceptors = createInterceptors();
  const beforeRequest = async (options) => {
    const opts = {
      ..._config,
      ...options,
      fetch: options.fetch ?? _config.fetch ?? globalThis.fetch,
      headers: mergeHeaders(_config.headers, options.headers),
      serializedBody: void 0
    };
    if (opts.security) {
      await setAuthParams(opts);
    }
    if (opts.requestValidator) {
      await opts.requestValidator(opts);
    }
    if (opts.body !== void 0 && opts.bodySerializer) {
      opts.serializedBody = opts.bodySerializer(opts.body);
    }
    if (opts.body === void 0 || opts.serializedBody === "") {
      opts.headers.delete("Content-Type");
    }
    const resolvedOpts = opts;
    const url = buildUrl(resolvedOpts);
    return { opts: resolvedOpts, url };
  };
  const request = async (options) => {
    const throwOnError = options.throwOnError ?? _config.throwOnError;
    const responseStyle = options.responseStyle ?? _config.responseStyle;
    let request2;
    let response;
    try {
      const { opts, url } = await beforeRequest(options);
      const requestInit = {
        redirect: "follow",
        ...opts,
        body: getValidRequestBody(opts)
      };
      request2 = new Request(url, requestInit);
      for (const fn of interceptors.request.fns) {
        if (fn) {
          request2 = await fn(request2, opts);
        }
      }
      const _fetch = opts.fetch;
      response = await _fetch(request2);
      for (const fn of interceptors.response.fns) {
        if (fn) {
          response = await fn(response, request2, opts);
        }
      }
      const result = {
        request: request2,
        response
      };
      if (response.ok) {
        const parseAs = (opts.parseAs === "auto" ? getParseAs(response.headers.get("Content-Type")) : opts.parseAs) ?? "json";
        if (response.status === 204 || response.headers.get("Content-Length") === "0") {
          let emptyData;
          switch (parseAs) {
            case "arrayBuffer":
            case "blob":
            case "text":
              emptyData = await response[parseAs]();
              break;
            case "formData":
              emptyData = new FormData();
              break;
            case "stream":
              emptyData = response.body;
              break;
            case "json":
            default:
              emptyData = {};
              break;
          }
          return opts.responseStyle === "data" ? emptyData : {
            data: emptyData,
            ...result
          };
        }
        let data;
        switch (parseAs) {
          case "arrayBuffer":
          case "blob":
          case "formData":
          case "text":
            data = await response[parseAs]();
            break;
          case "json": {
            const text2 = await response.text();
            data = text2 ? JSON.parse(text2) : {};
            break;
          }
          case "stream":
            return opts.responseStyle === "data" ? response.body : {
              data: response.body,
              ...result
            };
        }
        if (parseAs === "json") {
          if (opts.responseValidator) {
            await opts.responseValidator(data);
          }
          if (opts.responseTransformer) {
            data = await opts.responseTransformer(data);
          }
        }
        return opts.responseStyle === "data" ? data : {
          data,
          ...result
        };
      }
      const textError = await response.text();
      let jsonError;
      try {
        jsonError = JSON.parse(textError);
      } catch {
      }
      throw jsonError ?? textError;
    } catch (error) {
      let finalError = error;
      for (const fn of interceptors.error.fns) {
        if (fn) {
          finalError = await fn(finalError, response, request2, options);
        }
      }
      finalError = finalError || {};
      if (throwOnError) {
        throw finalError;
      }
      return responseStyle === "data" ? void 0 : {
        error: finalError,
        request: request2,
        response
      };
    }
  };
  const makeMethodFn = (method) => (options) => request({ ...options, method });
  const makeSseFn = (method) => async (options) => {
    const { opts, url } = await beforeRequest(options);
    return createSseClient({
      ...opts,
      body: opts.body,
      method,
      onRequest: async (url2, init) => {
        let request2 = new Request(url2, init);
        for (const fn of interceptors.request.fns) {
          if (fn) {
            request2 = await fn(request2, opts);
          }
        }
        return request2;
      },
      serializedBody: getValidRequestBody(opts),
      url
    });
  };
  const _buildUrl = (options) => buildUrl({ ..._config, ...options });
  return {
    buildUrl: _buildUrl,
    connect: makeMethodFn("CONNECT"),
    delete: makeMethodFn("DELETE"),
    get: makeMethodFn("GET"),
    getConfig,
    head: makeMethodFn("HEAD"),
    interceptors,
    options: makeMethodFn("OPTIONS"),
    patch: makeMethodFn("PATCH"),
    post: makeMethodFn("POST"),
    put: makeMethodFn("PUT"),
    request,
    setConfig,
    sse: {
      connect: makeSseFn("CONNECT"),
      delete: makeSseFn("DELETE"),
      get: makeSseFn("GET"),
      head: makeSseFn("HEAD"),
      options: makeSseFn("OPTIONS"),
      patch: makeSseFn("PATCH"),
      post: makeSseFn("POST"),
      put: makeSseFn("PUT"),
      trace: makeSseFn("TRACE")
    },
    trace: makeMethodFn("TRACE")
  };
};

// dist/generated/client.gen.js
var client = createClient(createConfig({ baseUrl: "http://127.0.0.1:8090" }));

// dist/generated/sdk.gen.js
var pushImage = (options) => (options.client ?? client).post({
  bodySerializer: null,
  security: [{ name: "X-Broker-Signature", type: "apiKey" }],
  url: "/image",
  ...options,
  headers: {
    "Content-Type": "application/octet-stream",
    ...options.headers
  }
});

// dist/fileBodyStream.js
import { open } from "node:fs/promises";
var FILE_BODY_CHUNK_BYTES = 256 * 1024;
function fileBodyStream(path) {
  let handle;
  let cancelled = false;
  let inFlight = Promise.resolve();
  let opening = Promise.resolve();
  const closeHandle = async () => {
    const h = handle;
    handle = void 0;
    if (h !== void 0)
      await h.close().catch(() => void 0);
  };
  return new ReadableStream({
    start() {
      opening = open(path, "r").then(async (opened) => {
        handle = opened;
        if (cancelled)
          await closeHandle();
      });
      return opening;
    },
    pull(controller) {
      const h = handle;
      if (h === void 0)
        return void 0;
      const read = (async () => {
        const buffer = Buffer.allocUnsafe(FILE_BODY_CHUNK_BYTES);
        try {
          const { bytesRead } = await h.read(buffer, 0, buffer.length, null);
          if (cancelled)
            return;
          if (bytesRead === 0) {
            await closeHandle();
            controller.close();
            return;
          }
          controller.enqueue(new Uint8Array(buffer.buffer, buffer.byteOffset, bytesRead));
        } catch (error) {
          await closeHandle();
          if (!cancelled)
            controller.error(error);
        }
      })();
      inFlight = read;
      return read;
    },
    async cancel() {
      cancelled = true;
      await opening.catch(() => void 0);
      await inFlight;
      await closeHandle();
    }
  }, { highWaterMark: 1 });
}

// dist/signing.js
import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
var SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
var PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
var ED25519_PRIVATE_KEY_BYTES = 32;
function privateKeyFromRaw(raw) {
  if (raw.length !== ED25519_PRIVATE_KEY_BYTES) {
    throw new Error(`Ed25519 private key must be ${ED25519_PRIVATE_KEY_BYTES} raw bytes`);
  }
  return createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, raw]),
    format: "der",
    type: "pkcs8"
  });
}
function signingPayload(method, path, timestampSeconds, nonce, rawBody) {
  return Buffer.concat([
    Buffer.from(`${method}
${path}
${timestampSeconds}
${nonce}
`, "utf8"),
    rawBody
  ]);
}
function signRequest(privateKeyRaw, method, path, timestampSeconds, nonce, rawBody) {
  const key = privateKeyFromRaw(privateKeyRaw);
  const signature = cryptoSign(null, signingPayload(method, path, timestampSeconds, nonce, rawBody), key);
  return signature.toString("base64");
}

// dist/imagePush.js
var IMAGE_MIN_FREE_BYTES = 5 * 1024 * 1024 * 1024;
function imagePushManifest(digest, size) {
  return Buffer.from(`${digest}
${size}
`, "utf8");
}

// dist/controlPlanePush.js
var IMAGE_PUSH_PATH = "/image";
var DEFAULT_PUSH_TIMEOUT_MS = 30 * 60 * 1e3;
function isAbortError(error) {
  return error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
}
function describeError(error) {
  if (error instanceof Error)
    return error.message;
  return typeof error === "string" ? error : "unknown error";
}
async function pushImage2(args) {
  const { size } = await stat(args.tarPath);
  const sizeStr = String(size);
  const timestamp = String(args.nowSeconds ?? Math.floor(Date.now() / 1e3));
  const nonce = args.nonce ?? randomBytes(16).toString("hex");
  const manifest = imagePushManifest(args.digest, sizeStr);
  const signature = signRequest(args.privateKeyRaw, "POST", IMAGE_PUSH_PATH, timestamp, nonce, manifest);
  const body = fileBodyStream(args.tarPath);
  const timeoutMs = args.timeoutMs ?? DEFAULT_PUSH_TIMEOUT_MS;
  const result = await pushImage({
    baseUrl: args.baseUrl,
    // Node's fetch requires this for any request carrying a streamed body;
    // neither the client's options nor its own types know the option, hence
    // the cast rather than a `@ts-expect-error` this repo's CI TypeScript
    // version may or may not agree needs one.
    ...{ duplex: "half" },
    signal: AbortSignal.timeout(timeoutMs),
    // The generated client defaults to following redirects. A 3xx here is a
    // refusal, not a delivery: following one turns the signed POST into a
    // body-less GET that can answer 200 for something that never loaded.
    redirect: "manual",
    headers: {
      "X-Broker-Timestamp": timestamp,
      "X-Broker-Nonce": nonce,
      "X-Broker-Signature": signature,
      "X-Image-Digest": args.digest,
      "X-Image-Size": sizeStr,
      "Content-Length": sizeStr
    },
    body
  });
  if (isAbortError(result.error)) {
    throw new Error(`image push did not finish within ${timeoutMs} ms`, {
      cause: result.error
    });
  }
  if (result.response === void 0) {
    throw result.error;
  }
  const { ok, status } = result.response;
  if (ok && result.error !== void 0) {
    throw new Error(`image push response body could not be read (HTTP ${String(status)}): ${describeError(result.error)}`, { cause: result.error });
  }
  const responseBody = ok ? result.data : typeof result.error === "object" ? result.error : void 0;
  return { ok, status, body: responseBody };
}

// dist/controlPlaneImagePush.js
var run = promisify(execFile);
var IMAGE_REF_PATTERN = /^ghcr\.io\/branchleft\/[a-z0-9][a-z0-9._-]*$/;
var MANIFEST_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
var ImageRefusedError = class extends Error {
  constructor(reason) {
    super(`refused: ${reason}`);
    this.name = "ImageRefusedError";
  }
};
async function sha256File(path) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) {
    hash.update(chunk);
  }
  return `sha256:${hash.digest("hex")}`;
}
async function pushOciImage(args) {
  if (!IMAGE_REF_PATTERN.test(args.imageRef)) {
    throw new ImageRefusedError(`image ref ${args.imageRef} is not a ghcr.io/branchleft/<name> ref`);
  }
  if (!MANIFEST_DIGEST_PATTERN.test(args.manifestDigest)) {
    throw new ImageRefusedError("manifest digest is not sha256:<64 lowercase hex>");
  }
  const ref = `${args.imageRef}@${args.manifestDigest}`;
  const { deps } = args;
  if (!await deps.verifyAttestation(ref, args.signerWorkflow)) {
    throw new ImageRefusedError(`unattested: ${ref} has no valid attestation from ${args.signerWorkflow}`);
  }
  await deps.pull(ref);
  const digests = await deps.repoDigests(ref);
  if (!digests.includes(ref)) {
    throw new ImageRefusedError(`pulled image is not the declared manifest digest ${args.manifestDigest}`);
  }
  await deps.save(ref, args.tarPath);
  if (args.maxBytes !== void 0) {
    const { size } = await stat2(args.tarPath);
    if (size > args.maxBytes) {
      throw new ImageRefusedError(`the saved image is ${size} bytes, over the ${args.maxBytes}-byte limit`);
    }
  }
  const tarDigest = await sha256File(args.tarPath);
  const push = await pushImage2({
    baseUrl: args.baseUrl,
    digest: tarDigest,
    tarPath: args.tarPath,
    privateKeyRaw: args.privateKeyRaw,
    ...args.nowSeconds === void 0 ? {} : { nowSeconds: args.nowSeconds }
  });
  return { tarDigest, push };
}
var ATTESTED_REPO = "branchLeft/ghost-platform";
function noAttestationLines(ref, signerWorkflow) {
  const tail = `no valid attestation for ${ref} from ${signerWorkflow} on refs/heads/main`;
  return [`::error::${tail}`, `error: ${tail}`];
}
function scriptOutput(err) {
  const { stdout, stderr, message } = err;
  const errText = typeof stderr === "string" ? stderr.trim() : "";
  const text2 = [stderr, stdout].map((s) => typeof s === "string" ? s : "").join("").trim();
  return { stderr: errText, text: text2 || (typeof message === "string" ? message : "") };
}
function lastLine(text2) {
  const lines = text2.split("\n");
  return (lines[lines.length - 1] ?? "").replace(/\r$/, "");
}
function realProvenanceDeps(options) {
  return {
    async verifyAttestation(ref, signerWorkflow) {
      try {
        await run(options.verifyScript, [ref, ATTESTED_REPO, signerWorkflow]);
        return true;
      } catch (err) {
        const output = scriptOutput(err);
        if (noAttestationLines(ref, signerWorkflow).includes(lastLine(output.stderr))) {
          return false;
        }
        throw new ImageRefusedError(`verify script refused ${ref}: ${output.text || "no output"}`);
      }
    },
    async pull(ref) {
      await run("docker", ["pull", ref]);
    },
    async repoDigests(ref) {
      const { stdout } = await run("docker", [
        "image",
        "inspect",
        "--format",
        "{{json .RepoDigests}}",
        ref
      ]);
      const parsed = JSON.parse(stdout);
      if (!Array.isArray(parsed) || !parsed.every((d) => typeof d === "string")) {
        throw new ImageRefusedError("docker inspect did not return a RepoDigests string array");
      }
      return parsed;
    },
    async save(ref, tarPath) {
      await run("docker", ["save", "-o", tarPath, ref]);
    }
  };
}

// dist/listedImagePush.js
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { rm } from "node:fs/promises";
import { join } from "node:path";
var LISTED_IMAGE_MAX_BYTES = 4 * 1024 * 1024 * 1024;
var NAME = /^[a-z0-9][a-z0-9._-]*$/;
var REPO = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
var DIGEST = /^sha256:[0-9a-f]{64}$/;
var ListedImageError = class extends Error {
  constructor(reason) {
    super(reason);
    this.name = "ListedImageError";
  }
};
function text(entry, key) {
  const value = entry[key];
  if (typeof value !== "string")
    throw new ListedImageError(`an image entry has no text for ${key}`);
  return value;
}
function checked(entry) {
  if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
    throw new ListedImageError("an image entry is not an object");
  }
  const record = entry;
  const image = {
    name: text(record, "name"),
    repository: text(record, "repository"),
    digest: text(record, "digest"),
    repo: text(record, "repo"),
    signer: text(record, "signer")
  };
  if (!NAME.test(image.name))
    throw new ListedImageError(`image name ${image.name} is not plain`);
  if (image.repository !== `ghcr.io/branchleft/${image.name}`) {
    throw new ListedImageError(`image ${image.name} is not a ghcr.io/branchleft repository`);
  }
  if (image.digest !== "" && !DIGEST.test(image.digest)) {
    throw new ListedImageError(`image ${image.name} has a malformed digest`);
  }
  if (!REPO.test(image.repo))
    throw new ListedImageError(`image ${image.name} names no owner/repo`);
  const prefix = `${image.repo}/.github/workflows/`;
  if (!image.signer.startsWith(prefix) || !image.signer.endsWith(".yml")) {
    throw new ListedImageError(`image ${image.name} is signed outside ${image.repo}`);
  }
  return image;
}
function listedImages(document) {
  const entries = typeof document === "object" && document !== null && !Array.isArray(document) ? document.images : void 0;
  if (!Array.isArray(entries))
    throw new ListedImageError("the image list has no images array");
  return entries.map(checked).filter((image) => image.digest !== "");
}
function createSentLedger(path) {
  const load = () => {
    if (!existsSync(path))
      return /* @__PURE__ */ new Set();
    const file = JSON.parse(readFileSync(path, "utf8"));
    return new Set(file.sent);
  };
  const key = (host, name, digest) => `${host}|${name}|${digest}`;
  return {
    has: (host, name, digest) => load().has(key(host, name, digest)),
    record(host, name, digest) {
      const sent = load();
      sent.add(key(host, name, digest));
      writeFileSync(path, JSON.stringify({ sent: [...sent].sort() }) + "\n");
    }
  };
}
async function pushListedImages(args) {
  const outcomes = [];
  for (const image of args.images) {
    if (args.ledger.has(args.host, image.name, image.digest)) {
      outcomes.push({ name: image.name, outcome: "skipped" });
      continue;
    }
    const tarPath = join(args.workDir, `${image.name}.tar`);
    try {
      const result = await pushOciImage({
        imageRef: image.repository,
        manifestDigest: image.digest,
        signerWorkflow: image.signer,
        baseUrl: args.baseUrl,
        privateKeyRaw: args.privateKeyRaw,
        tarPath,
        deps: args.deps,
        maxBytes: args.maxBytes,
        ...args.nowSeconds === void 0 ? {} : { nowSeconds: args.nowSeconds }
      });
      if (result.push.ok && result.push.status === 200) {
        args.ledger.record(args.host, image.name, image.digest);
        outcomes.push({ name: image.name, outcome: "sent", status: 200 });
      } else {
        outcomes.push({
          name: image.name,
          outcome: "refused",
          reason: `the receiver answered ${result.push.status}`
        });
      }
    } catch (error) {
      const reason = error instanceof Error ? error.message : "unknown error";
      outcomes.push({ name: image.name, outcome: "refused", reason });
    } finally {
      await rm(tarPath, { force: true });
    }
  }
  return outcomes;
}

// dist/listedImagePushCli.js
var realCliDeps = {
  readListFile: (path) => readFileSync2(path, "utf8"),
  readKey: (path) => readFile(path),
  provenance: (verifyScript) => realProvenanceDeps({ verifyScript }),
  ledger: createSentLedger,
  push: pushListedImages
};
function required(env, name) {
  const value = env[name];
  if (value === void 0 || value === "")
    throw new Error(`${name} is not set`);
  return value;
}
async function runListedPush(env, deps = realCliDeps) {
  const images = listedImages(JSON.parse(deps.readListFile(required(env, "LISTED_IMAGES_FILE"))));
  if (images.length === 0)
    return { exitCode: 0, lines: ['{"listed":0}'] };
  const privateKeyRaw = await deps.readKey(required(env, "PUSH_KEY_PATH"));
  const outcomes = await deps.push({
    images,
    baseUrl: required(env, "PUSH_BASE_URL"),
    privateKeyRaw,
    workDir: required(env, "LISTED_IMAGES_WORK_DIR"),
    deps: deps.provenance(required(env, "VERIFY_SCRIPT")),
    ledger: deps.ledger(required(env, "LISTED_IMAGES_LEDGER")),
    host: env["LISTED_IMAGES_HOST"] ?? "demo1",
    maxBytes: LISTED_IMAGE_MAX_BYTES
  });
  const exitCode = outcomes.every((outcome) => outcome.outcome !== "refused") ? 0 : 1;
  return { exitCode, lines: outcomes.map((outcome) => JSON.stringify(outcome)) };
}
function isEntryPoint(argv1, moduleUrl) {
  if (argv1 === void 0)
    throw new Error("no script path: the CLI must be run as a file");
  return realpathSync(argv1) === realpathSync(fileURLToPath(moduleUrl));
}
if (isEntryPoint(process.argv[1], import.meta.url)) {
  const result = await runListedPush(process.env);
  for (const line of result.lines)
    process.stdout.write(`${line}
`);
  process.exit(result.exitCode);
}
export {
  isEntryPoint,
  realCliDeps,
  runListedPush
};
