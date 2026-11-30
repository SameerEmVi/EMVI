// UI text layer (English-only).
//
// The English source text is the key: t("System logs") returns it as-is, with
// {name} placeholders filled from the vars argument: t("{count} lines", { count: 3 }).
// The app ships in English only; there is no locale switching.

export const locale = "en" as const;

/** BCP 47 tag for Intl / toLocaleString calls, e.g. date.toLocaleString(intlLocale). */
export const intlLocale = "en-US";

if (typeof document !== "undefined") document.documentElement.lang = locale;

export type TVars = Record<string, string | number>;

export function t(key: string, vars?: TVars): string {
  if (!vars) return key;
  return key.replace(/\{(\w+)\}/g, (m, name: string) =>
    Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : m,
  );
}
