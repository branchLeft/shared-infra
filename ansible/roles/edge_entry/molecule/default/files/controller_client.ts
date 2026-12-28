// The provisioning controller's own client, run once against the scenario's sshd. Everything that
// decides what is sent and how the answer is read comes from the release bundle ops1 is pinned to:
// the configuration parser, the ssh transport, the edge adapter and its record of published names.
// The one stand-in is the app host's answer to "which ports does this slot hold", because the
// scenario has no app host.
//
// Arguments: BUNDLE_LIB CONFIG publish|withdraw SLOT HOSTNAME PORT
// Exit: 0 done, 10 the client stopped the step for good, 11 the client would try again, 2 usage.
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

interface Claim {
  readonly uid: number;
  readonly portA: number;
  readonly portB: number;
  readonly portHealth: number;
}

interface Endpoint {
  readonly user: string;
  readonly host: string;
}

interface SshSettings {
  readonly target: Endpoint;
  readonly jumpHops: readonly Endpoint[];
}

interface EdgeSettings extends SshSettings {
  readonly platformZone: string;
}

interface RunConfig {
  readonly stateFile: string;
  readonly sshEntry?: SshSettings;
  readonly edgeEntry?: EdgeSettings;
}

interface StepRequest {
  readonly key: string;
  readonly id: string;
  readonly idempotencyKey: string;
  readonly inputs: Readonly<Record<string, string | readonly string[]>>;
}

/** The parts of the bundle this file calls, by the module that holds each. */
interface Bundle {
  readonly parseRunConfig: (value: unknown) => RunConfig;
  readonly hopConfigProblems: (settings: SshSettings) => Promise<string[]>;
  readonly SshEntryTransport: new (
    settings: SshSettings,
    env: NodeJS.ProcessEnv,
    verbs: readonly string[]
  ) => object;
  readonly EDGE_ENTRY_VERBS: readonly string[];
  readonly FileEdgeHostnames: new (directory: string) => object;
  readonly EdgeEntryHost: new (options: Readonly<Record<string, unknown>>) => {
    run(request: StepRequest): Promise<void>;
  };
  readonly PermanentStepError: new (message: string) => Error;
}

const MODULES = [
  'runConfig',
  'sshEntryTransport',
  'edgeEntryHost',
  'edgeHostnames',
  'errors',
] as const;

const EXIT = { done: 0, usage: 2, refused: 10, retry: 11 } as const;

async function loadBundle(library: string): Promise<Bundle> {
  const loaded: object[] = [];
  for (const name of MODULES) {
    loaded.push((await import(join(library, 'src', `${name}.js`))) as object);
  }
  return Object.assign({}, ...loaded) as Bundle;
}

async function main(argv: readonly string[]): Promise<number> {
  const [library, configFile, verb, slot, hostname, portText] = argv;
  const port = Number(portText);
  if (
    library === undefined ||
    configFile === undefined ||
    slot === undefined ||
    hostname === undefined ||
    (verb !== 'publish' && verb !== 'withdraw') ||
    !Number.isInteger(port)
  ) {
    console.error('usage: BUNDLE_LIB CONFIG publish|withdraw SLOT HOSTNAME PORT');
    return EXIT.usage;
  }

  const bundle = await loadBundle(library);
  const config = bundle.parseRunConfig(JSON.parse(await readFile(configFile, 'utf8')));
  const { sshEntry, edgeEntry } = config;
  if (sshEntry === undefined || edgeEntry === undefined) {
    console.error('the configuration has no sshEntry or no edgeEntry');
    return EXIT.usage;
  }

  // The same three steps the controller takes for its edge port when it starts.
  const settings = { ...sshEntry, target: edgeEntry.target, jumpHops: edgeEntry.jumpHops };
  const problems = await bundle.hopConfigProblems(settings);
  if (problems.length > 0) {
    console.error(`the hops are not pinned: ${problems.join('; ')}`);
    return EXIT.usage;
  }
  const claim: Claim = { uid: port, portA: port, portB: port + 1, portHealth: port + 2 };
  const edge = new bundle.EdgeEntryHost({
    transport: new bundle.SshEntryTransport(settings, process.env, bundle.EDGE_ENTRY_VERBS),
    claims: { claimOf: () => Promise.resolve(claim) },
    hostnames: new bundle.FileEdgeHostnames(join(dirname(config.stateFile), 'edge-hostnames')),
    appHostIp: sshEntry.target.host,
    platformZone: edgeEntry.platformZone,
    fallback: { run: () => Promise.reject(new Error('the edge adapter did not take the step')) },
  });

  const id = `${verb}-hostnames`;
  try {
    await edge.run({
      key: id,
      id,
      idempotencyKey: `${slot}-${id}`,
      inputs: { slot, hostnames: [hostname] },
    });
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'an error with no message');
    return error instanceof bundle.PermanentStepError ? EXIT.refused : EXIT.retry;
  }
  return EXIT.done;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    console.error(error instanceof Error ? error.message : 'an error with no message');
    process.exitCode = EXIT.usage;
  }
);
