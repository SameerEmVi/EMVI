# UI text

The app ships in English only. The English source text is the key:
`t(key, vars)` returns the key, filling `{name}` placeholders from `vars`. It is
shared by React components, module constants, toasts and non-React helpers.

```ts
import { t } from "@/i18n";
t("System logs");               // "System logs"
t("{count} lines", { count: 3 }); // "3 lines"
```

Date and number formatting uses `intlLocale` (`en-US`), and the HTML `lang`
attribute is `en`.

There is no locale switching: EMVI previously shipped Turkish and Simplified
Chinese dictionaries and a language selector; these were removed so the UI is
English-only. To reintroduce localization, restore a dictionary lookup in `t()`
and a locale selector.
