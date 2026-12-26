import type { Lang } from "../backend/types";
import { de } from "./languages/de";
import { en } from "./languages/en";
import { es } from "./languages/es";
import { fr } from "./languages/fr";
import { ru } from "./languages/ru";

export type Key = keyof typeof en;
/** One sentence, or one per plural form of the language. */
type Text = string | ({ other: string } & Partial<Record<Intl.LDMLPluralRule, string>>);
/** A language that lacks a text does not compile. */
export type Texts = Record<Key, Text>;

const texts: Record<Lang, Texts> = { en, fr, es, de, ru };

/** Every language, under its own name. */
export const languages: { code: Lang; name: string }[] = [
  { code: "en", name: "English" },
  { code: "fr", name: "Français" },
  { code: "es", name: "Español" },
  { code: "de", name: "Deutsch" },
  { code: "ru", name: "Русский" },
];

/** `n` fills `{n}` and chooses the plural form; `total` fills `{total}`. */
export function text(lang: Lang, key: Key, n?: number, total?: number): string {
  const found = texts[lang][key];
  const sentence = typeof found === "string" ? found : (found[new Intl.PluralRules(lang).select(n ?? 0)] ?? found.other);
  const number = (value: number | undefined) => value?.toLocaleString(lang) ?? "";
  return sentence.replace("{n}", number(n)).replace("{total}", number(total));
}
