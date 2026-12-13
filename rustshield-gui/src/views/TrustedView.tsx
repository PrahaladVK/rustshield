import type { AllowedItem } from "../api";
import { Icon, icons } from "../components/Icon";
import { Empty, PageHead } from "../components/ui";
import { fileName, folderOf, when } from "../words";

function displayName(item: AllowedItem): string {
  if (item.file_name) return item.file_name;
  return item.file_path ? fileName(item.file_path) : "Unnamed file";
}

export function TrustedView({ items, onRemove }: { items: AllowedItem[]; onRemove: (item: AllowedItem) => void }) {
  return (
    <div className="page">
      <PageHead title="Trusted files">
        Files you've chosen to trust. RustShield won't flag or block them. Remove a file here to have it checked again.
      </PageHead>
      <section className="card">
        {items.length === 0 ? (
          <Empty
            icon={icons.heart}
            title="No trusted files"
            text="When you restore or trust a file, it appears here."
          />
        ) : (
          <div className="list">
            {items.map((item) => (
              <div className="row" key={item.id}>
                <div className="row-icon good">
                  <Icon d={icons.check} />
                </div>
                <div className="row-main">
                  <div className="row-title" title={item.file_path ?? undefined}>
                    {displayName(item)}
                  </div>
                  <div className="row-sub">{item.file_path ? folderOf(item.file_path) : "Trusted by its contents"}</div>
                </div>
                <div className="row-side">
                  <span className="row-time">Added {when(item.added_at)}</span>
                  <button className="btn sm danger-ghost" onClick={() => onRemove(item)}>
                    Stop trusting
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
