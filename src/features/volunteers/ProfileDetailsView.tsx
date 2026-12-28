import { type Geo } from "../geography/model";
import { parseCommaList, parseReferences, preferredAreaLabels } from "./profileStructure";
import styles from "./Profile.module.css";

// Allowlist rendering: only these known profile keys can ever render,
// in this order. Unknown or future detail keys (which may be
// sensitive) are never auto-disclosed, whatever the payload holds.
const PROFILE_DETAIL_FIELDS: ReadonlyArray<{ key: string; label: string }> = [
  { key: "full_name", label: "Full name" },
  { key: "phone", label: "Phone" },
  { key: "address", label: "Full address" },
  { key: "area", label: "Full address" },
  { key: "union_council", label: "Union Council" },
  { key: "education", label: "Education" },
  { key: "skills", label: "Skills" },
  { key: "languages", label: "Languages" },
  { key: "experience", label: "Legacy experience notes" },
  { key: "availability", label: "Availability" },
  { key: "preference", label: "Preference" },
  { key: "transport", label: "Transport" },
  { key: "smartphone", label: "Smartphone" },
  { key: "preferred_areas", label: "Preferred work areas" },
  { key: "bio", label: "About" },
  { key: "references", label: "References" },
];

export function ProfileDetailsView({
  details,
  geographies,
}: {
  details: Record<string, unknown>;
  geographies: Geo[];
}) {
  // Legacy rows store the home address under `area`; show it once.
  const fields = PROFILE_DETAIL_FIELDS.filter(
    (field) => field.key !== "area" || !details.address,
  );
  return (
    <div className="detail-fields">
      {fields.map(({ key, label }) => {
        if (!(key in details)) return null;
        const value = details[key];
        if (key === "preferred_areas") {
          const areas = preferredAreaLabels(value, geographies);
          return (
            <div key={key}>
              <small>{label}</small>
              <p>{areas.length ? areas.join(" · ") : typeof value === "string" && value && !value.startsWith("[") ? value : "—"}</p>
            </div>
          );
        }
        if (key === "references") {
          const refs = parseReferences(value);
          return (
            <div key={key} className={styles.detailSpan}>
              <small>{label}</small>
              {refs.length ? refs.map((ref) => (
                <p key={ref.id}>
                  <strong>{ref.name || "Reference"}</strong>
                  {ref.designation ? ` · ${ref.designation}` : ""}
                  {ref.organization ? ` · ${ref.organization}` : ""}
                  {ref.relationship ? ` · ${ref.relationship}` : ""}
                  {ref.phone ? ` · ${ref.phone}` : ""}
                  {ref.email ? ` · ${ref.email}` : ""}
                  {ref.notes ? ` — ${ref.notes}` : ""}
                </p>
              )) : <p>—</p>}
            </div>
          );
        }
        if (key === "skills" || key === "languages") {
          const rows = parseCommaList(value);
          return (
            <div key={key}>
              <small>{label}</small>
              <p>{rows.join(" · ") || "—"}</p>
            </div>
          );
        }
        return (
          <div key={key}>
            <small>{label}</small>
            <p>{typeof value === "string" && value ? value : "—"}</p>
          </div>
        );
      })}
    </div>
  );
}
