export type PolicyTone = "red" | "green" | "accent";

export function policyTone(policy: string): PolicyTone {
  if (isRejectPolicy(policy)) return "red";
  return isDirectPolicy(policy) ? "green" : "accent";
}

export function isRejectPolicy(policy: string): boolean {
  const name = policy.toUpperCase();
  return name === "REJECT" || name.startsWith("REJECT-");
}

export function isDirectPolicy(policy: string): boolean {
  return policy.toUpperCase() === "DIRECT";
}

export { isRejectPolicy as isReject };
