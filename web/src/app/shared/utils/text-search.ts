/** A text between double quotes (not closed while it is typed: up to the end), else a word. */
const WORD = /"[^"]*"?|\S+/g;

/** In capitals: "or" is a word of the text. */
export const OR = 'OR';

/** The words of a search; a quoted text is one word, which keeps its quotes. */
export function splitSearch(raw: string): string[] {
  return raw.match(WORD) ?? [];
}

/** The text a word looks for, in lower case and without quotes. */
function wordText(word: string): string {
  const text = word.startsWith('"') ? word.replaceAll('"', '').trim().replace(/\s+/g, ' ') : word;
  return text.toLocaleLowerCase();
}

/**
 * The texts a search looks for, those linked by ``OR`` together; an ``OR`` that links nothing
 * (still being typed) is ignored, except alone: it is then the text to find.
 */
export function textGroups(query: string): string[][] {
  const words = splitSearch(query);
  if (words.length === 1) {
    const text = wordText(words[0]);
    return text ? [[text]] : [];
  }
  const groups: string[][] = [];
  let linked = false;
  for (const word of words) {
    const text = wordText(word);
    if (word === OR) {
      linked = groups.length > 0;
    } else if (text && linked) {
      groups[groups.length - 1].push(text);
      linked = false;
    } else if (text) {
      groups.push([text]);
    }
  }
  return groups;
}

/**
 * Whether a text matches a search, as the server does: ``scan base`` finds both words, in any
 * order, ``"scan base"`` this exact text and ``scan OR base`` one of the words or both;
 * case-insensitive, an empty search matches everything.
 */
export function matchesText(text: string, query: string): boolean {
  const searched = text.toLocaleLowerCase();
  return textGroups(query).every((group) => group.some((term) => searched.includes(term)));
}
