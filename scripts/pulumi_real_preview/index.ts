// The scratch Pulumi program that scripts/pulumi_real_preview_cases.py records previews of. It is
// compiled and run only in CI, against a file backend in a temporary directory: no stack here is
// real, and it reads no cloud. Each resource keeps one file under PROBE_DIR, so a file changed by
// hand is a change made behind Pulumi's back, which a refresh finds. Config switches choose the
// case: valueA (update), extra (create), dropB (delete), bName (replace), message (an output only),
// boom (a program that throws), upstreamRef (a StackReference, as the real stacks have).
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as pulumi from '@pulumi/pulumi';

interface ProbeInputs {
  fileName: string;
  contents: string;
}

function probePath(fileName: string): string {
  const dir = process.env.PROBE_DIR;
  if (dir === undefined || dir === '') {
    throw new Error('PROBE_DIR is not set');
  }
  return path.join(dir, fileName);
}

class ProbeProvider implements pulumi.dynamic.ResourceProvider {
  async create(inputs: ProbeInputs): Promise<pulumi.dynamic.CreateResult> {
    fs.writeFileSync(probePath(inputs.fileName), inputs.contents, 'utf8');
    return { id: inputs.fileName, outs: { fileName: inputs.fileName, contents: inputs.contents } };
  }

  async read(id: string, props: ProbeInputs): Promise<pulumi.dynamic.ReadResult> {
    let contents: string;
    try {
      contents = fs.readFileSync(probePath(props.fileName), 'utf8');
    } catch {
      contents = '<missing>';
    }
    return { id, props: { fileName: props.fileName, contents } };
  }

  async diff(
    _id: string,
    olds: ProbeInputs,
    news: ProbeInputs
  ): Promise<pulumi.dynamic.DiffResult> {
    const replaces = olds.fileName !== news.fileName ? ['fileName'] : [];
    const changes = replaces.length > 0 || olds.contents !== news.contents;
    return { changes, replaces, deleteBeforeReplace: true };
  }

  async update(
    _id: string,
    _olds: ProbeInputs,
    news: ProbeInputs
  ): Promise<pulumi.dynamic.UpdateResult> {
    fs.writeFileSync(probePath(news.fileName), news.contents, 'utf8');
    return { outs: { fileName: news.fileName, contents: news.contents } };
  }

  async delete(_id: string, props: ProbeInputs): Promise<void> {
    fs.rmSync(probePath(props.fileName), { force: true });
  }
}

class Probe extends pulumi.dynamic.Resource {
  declare readonly fileName: pulumi.Output<string>;
  declare readonly contents: pulumi.Output<string>;

  constructor(
    name: string,
    fileName: string,
    contents: string,
    opts?: pulumi.CustomResourceOptions
  ) {
    super(new ProbeProvider(), name, { fileName, contents }, opts);
  }
}

const config = new pulumi.Config();
if (config.getBoolean('boom') === true) {
  throw new Error('scratch boom: deliberate program failure');
}

// The probes are top-level: a ComponentResource in this file would make the StackReference below
// a finding of the standards' Pulumi check (PUL-5), and the drift check does not need a component.
new Probe('a', 'a.txt', config.get('valueA') ?? 'alpha');
if (!config.getBoolean('dropB')) {
  new Probe('b', config.get('bName') ?? 'b.txt', 'bee');
}
if (config.getBoolean('extra')) {
  new Probe('c', 'c.txt', 'see');
}

const upstreamRef = config.get('upstreamRef');
export const shared =
  upstreamRef === undefined
    ? 'from-upstream'
    : new pulumi.StackReference(upstreamRef).getOutput('shared');
export const message = config.get('message') ?? 'hello';
export const count = 2;
