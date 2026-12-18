/**
 * Secrets pulled out of source code by the Code Scanner. The scanner stores them here, opens the
 * Env Variables page, and that page picks them up once as a draft to review and encrypt.
 */
export interface EnvDraft {
  projectName: string;
  lines: string[];
}

let pending: EnvDraft | null = null;

export function queueEnvDraft(draft: EnvDraft) {
  pending = draft;
}

export function takeEnvDraft(): EnvDraft | null {
  const out = pending;
  pending = null;
  return out;
}
