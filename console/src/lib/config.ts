export interface OddleafRuntimeConfig {
  basePath: string;
}

let cachedConfig: OddleafRuntimeConfig | null = null;

export function getRuntimeConfig(): OddleafRuntimeConfig {
  if (cachedConfig) return cachedConfig;
  let basePath = '';
  try {
    const el = document.getElementById('oddleaf-config');
    if (el?.textContent) {
      const parsed = JSON.parse(el.textContent) as Partial<OddleafRuntimeConfig>;
      if (typeof parsed.basePath === 'string') {
        basePath = parsed.basePath.trim();
      }
    }
  } catch {
    basePath = '';
  }
  if (basePath === '/') basePath = '';
  if (basePath && !basePath.startsWith('/')) basePath = '/' + basePath;
  if (basePath.endsWith('/')) basePath = basePath.slice(0, -1);
  cachedConfig = { basePath };
  return cachedConfig;
}

export function apiUrl(path: string): string {
  const { basePath } = getRuntimeConfig();
  const normalized = path.startsWith('/') ? path : '/' + path;
  return `${basePath}${normalized}`;
}
