// See index.comments.md, block 1.

export { assertAdoption, Host } from './host';
export type { AdoptArgs, HostArgs, HostRole } from './host';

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
