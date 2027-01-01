/** A text between double quotes (not closed while it is typed: up to the end), else a word. */
const WORD = /"[^"]*"?|\S+/g;

/** The words of a search; a quoted text is one word, which keeps its quotes. */
export function splitSearch(raw: string): string[] {
  return raw.match(WORD) ?? [];
}

/** The texts a search looks for, in lower case and without quotes. */
export function textTerms(query: string): string[] {
  return splitSearch(query)
    .map((word) =>
      word.startsWith('"') ? word.replaceAll('"', '').trim().replace(/\s+/g, ' ') : word,
    )
    .filter(Boolean)
    .map((term) => term.toLocaleLowerCase());
}

/**
 * Whether a text matches a search, as the server does: ``scan base`` finds one of the words, or
 * both, ``"scan base"`` this exact text; case-insensitive, an empty search matches everything.
 */
export function matchesText(text: string, query: string): boolean {
  const terms = textTerms(query);
  const searched = text.toLocaleLowerCase();
  return !terms.length || terms.some((term) => searched.includes(term));
}
