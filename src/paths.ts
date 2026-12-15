/**
 * Path safety — §7.11 "路径规范化 + 越界检查".
 *
 * The implementation deliberately refuses to guess: a path is either provably
 * inside an allowed root after full normalisation, or it is rejected. Symlinks
 * are resolved by the caller (Electron main process has `realpath`); this module
 * only guarantees the lexical containment contract, which is what the sandbox
 * checks before handing a path to the OS.
 */

export type PathError = 'PATH_INVALID' | 'PATH_TRAVERSAL' | 'PATH_OUTSIDE_ROOTS';

export function normalizePath(input: string): string {
  if (input.includes('\0')) throw new Error('PATH_INVALID');
  const unified = input.replace(/\\/g, '/');
  const isUnc = unified.startsWith('//');
  const driveMatch = /^([a-zA-Z]):/.exec(unified);
  const drive = driveMatch ? `${driveMatch[1] as string}:` : '';
  const rooted = unified.startsWith('/') || unified.startsWith('//') || Boolean(drive);

  const rest = drive ? unified.slice(2) : unified;
  const segments: string[] = [];
  for (const raw of rest.split('/')) {
    if (raw === '' || raw === '.') continue;
    if (raw === '..') {
      if (segments.length === 0) {
        // Escaping above the root: keep the marker so containment fails rather
        // than silently clamping to "/" (clamping is how traversal bugs hide).
        segments.push('..');
        continue;
      }
      const last = segments[segments.length - 1];
      if (last === '..') segments.push('..');
      else segments.pop();
      continue;
    }
    segments.push(raw);
  }

  const joined = segments.join('/');
  if (drive) return `${drive}/${joined}`;
  if (isUnc) return `//${joined}`;
  if (rooted) return `/${joined}`;
  return joined;
}

const looksWindows = (path: string): boolean => /^[a-zA-Z]:\//.test(path) || path.startsWith('//');

export function isInside(child: string, parent: string): boolean {
  let c: string;
  let p: string;
  try {
    c = normalizePath(child);
    p = normalizePath(parent);
  } catch {
    return false;
  }
  if (c.includes('..')) return false;
  const windows = looksWindows(p) || looksWindows(c);
  const cc = windows ? c.toLowerCase() : c;
  const pp = windows ? p.toLowerCase() : p;
  const trimmedParent = pp.endsWith('/') ? pp.slice(0, -1) : pp;
  if (cc === trimmedParent) return true;
  return cc.startsWith(`${trimmedParent}/`);
}

export interface PathVerdict {
  ok: boolean;
  resolved?: string;
  code?: PathError;
}

export function guardPath(requested: string, roots: readonly string[]): PathVerdict {
  if (!requested || requested.includes('\0')) return { ok: false, code: 'PATH_INVALID' };
  let resolved: string;
  try {
    resolved = normalizePath(requested);
  } catch {
    return { ok: false, code: 'PATH_INVALID' };
  }
  if (resolved.split('/').includes('..')) return { ok: false, code: 'PATH_TRAVERSAL', resolved };
  if (roots.length === 0) return { ok: false, code: 'PATH_OUTSIDE_ROOTS', resolved };
  const allowed = roots.some((root) => isInside(resolved, root));
  return allowed ? { ok: true, resolved } : { ok: false, code: 'PATH_OUTSIDE_ROOTS', resolved };
}
