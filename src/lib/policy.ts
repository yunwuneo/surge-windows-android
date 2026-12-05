import type { Tone } from "../components/ui/Tag";

/**
 * Policy colouring used consistently across the app: colour only carries a semantic state.
 * REJECT is red; DIRECT and every proxy policy stay quiet and neutral.
 */
export function policyTone(policy: string): Tone {
  return policy.toUpperCase() === "REJECT" ? "red" : "gray";
}

export function isReject(policy: string): boolean {
  return policy.toUpperCase() === "REJECT";
}
