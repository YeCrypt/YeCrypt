/**
 * Files dropped on the window while another page is open. The global drop handler stores them
 * here, navigates to Encrypt or Decrypt, and that page picks them up once on mount.
 */
let pending: string[] | null = null;

/** Extensions that Decrypt understands; anything else (or a folder) goes to Encrypt. */
const DECRYPTABLE = /\.(yec|part\d{3,})$/i;

export function queueDrop(paths: string[]) {
  pending = paths;
}

export function takeDrop(): string[] | null {
  const out = pending;
  pending = null;
  return out;
}

/** Decrypt when every dropped file is a YeCrypt container, Encrypt otherwise. */
export function dropDestination(paths: string[]): "/encrypt" | "/decrypt" {
  return paths.length > 0 && paths.every((p) => DECRYPTABLE.test(p)) ? "/decrypt" : "/encrypt";
}
