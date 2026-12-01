// Must stay in sync with finding_key() in database/queries/evidence.py
export const findingKey = (f) => {
  const location = f.location || f.endpoint || f.url || "";
  const parameter = f.parameter || f.parameter_name || f.param || f.field || "";
  return [f.type, location, parameter, f.header].map((v) => v || "").join("|");
};
