/** Facts about containers that Compose, Kubernetes and Terraform share. */

/** Added to a container, each of these is a known way out of it, or gives control over the network of the host. */
const DANGEROUS = new Set(['ALL', 'SYS_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'SYS_RAWIO', 'SYS_BOOT', 'DAC_READ_SEARCH', 'NET_ADMIN', 'BPF']);

export const isDangerousCapability = (name: string): boolean => DANGEROUS.has(name.toUpperCase().replace(/^CAP_/, ''));

export const isRuntimeSocket = (path: string): boolean => /^(?:\/var)?\/run\/(?:[\w-]{1,40}\/){0,3}(?:docker|containerd|crio|podman|buildkitd)\.sock$/.test(path);

/** `root`, `0` or `0:0`. */
export const isRootUser = (user: string): boolean => /^(?:root|0+)(?::|$)/.test(user.trim());
