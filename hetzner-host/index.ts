// The package's whole public surface. Unlike `hetzner/index.ts` (which this
// package's four files came from), importing this file constructs no Pulumi
// resource: every export here is a class, a function or a constant, so there
// is no module-scope state a consumer could pick up by accident. That is what
// makes a single-entry-point package safe here where it was not safe for
// `hetzner/`'s own root — that file pulls in `./network`, which builds the
// network and subnet at module scope.

export { assertAdoption, assertVolumes, Host } from './host';
export type { AdoptArgs, HostArgs, HostRole, HostVolume } from './host';

export {
  assertSshSourceAddress,
  EDGE_RULES,
  edgeRulesSshFrom,
  INTERNAL_RULES,
  privateOnlyViolations,
  sshFromOneAddressViolations,
  sshRestrictedRules,
} from './firewalls';
export type { PublicNets } from './firewalls';

export {
  assertDeployPublicKey,
  assertEnrolment,
  assertPgpPublicKeyBlock,
  assertPullBootstrap,
  renderCloudInit,
} from './cloudInit';
export type { CloudInitArgs, Enrolment, PullBootstrap, PullBootstrapFile } from './cloudInit';

export {
  ADDRESS_REGISTER,
  APP_HOST_IPS,
  duplicateAddresses,
  ESTATE_LOCATION,
  HOST_IPS,
  NETWORK_CIDR,
  SUBNET_CIDR,
  TENANTS_HOST_IPS,
  TENANTS_RESERVED_HOST_IPS,
} from './addressPlan';
export type {
  AddressProject,
  EstateLocation,
  EuCentralLocation,
  RegisteredAddress,
} from './addressPlan';
