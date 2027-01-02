/** ``#F12`` / ``#R7``: the former way to name a finding or a report. */
const HASH_NUMBER = /^#([FR])(\d{1,15})$/i;
const HASH_QUALIFIER = /^#(?:[FR]?\d{1,15}|[FR]\d{0,15}\*|(?:finding|report)s?:.*)$/i;
const HASH_RULE = /^#(?=[^*]*[\d*])[A-Z][\w.:-]{0,59}\*?$/i;

/**
 * A word of a search in the current syntax: ``#F12`` is ``finding:12``, ``#PY-004``
 * ``rule:PY-004``; any other word as is ("#include" stays text).
 *
 * DEPRECATED(remove-in=16.0.0): the "#" syntax, kept for the links already saved
 * (``?search=#F12``): remove this file and its calls.
 */
export function withoutHash(word: string): string {
  const number = HASH_NUMBER.exec(word);
  if (number) {
    return `${number[1].toUpperCase() === 'F' ? 'finding' : 'report'}:${number[2]}`;
  }
  if (HASH_QUALIFIER.test(word)) {
    return word.slice(1);
  }
  return HASH_RULE.test(word) ? `rule:${word.slice(1)}` : word;
}
