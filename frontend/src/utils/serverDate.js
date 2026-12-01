// The API stores UTC timestamps without a timezone suffix; without one the browser reads them as local time.
export function parseServerDate(value) {
  if (!value) return new Date(NaN);
  const text = String(value);
  return new Date(/(Z|[+-]\d\d:?\d\d)$/.test(text) ? text : `${text}Z`);
}
