import type { QuarantineItem } from "../api";
import { Icon, icons } from "../components/Icon";
import { Empty, PageHead } from "../components/ui";
import { fileName, folderOf, threatInfo, when } from "../words";

function QuarantineRow({
  item,
  onRestore,
  onDelete,
}: {
  item: QuarantineItem;
  onRestore: (item: QuarantineItem) => void;
  onDelete: (item: QuarantineItem) => void;
}) {
  const threat = threatInfo(item.threat_name);
  const name = fileName(item.original_path);
  return (
    <div className="row">
      <div className="row-icon bad">
        <Icon d={icons.lock} />
      </div>
      <div className="row-main">
        <div className="row-title" title={item.original_path}>
          {name}
        </div>
        <div className="row-sub">From {folderOf(item.original_path) || "an unknown folder"}</div>
      </div>
      <div className="row-side">
        <span className="pill bad" title={threat.about}>
          {threat.name}
        </span>
        <span className="row-time">{when(item.quarantined_at)}</span>
        <button className="btn sm" onClick={() => onRestore(item)}>
          <Icon d={icons.undo} size={15} />
          Restore
        </button>
        <button className="btn sm danger-ghost" onClick={() => onDelete(item)} aria-label={`Delete ${name}`}>
          <Icon d={icons.trash} size={15} />
          Delete
        </button>
      </div>
    </div>
  );
}

export function QuarantineView({
  items,
  onRestore,
  onDelete,
}: {
  items: QuarantineItem[];
  onRestore: (item: QuarantineItem) => void;
  onDelete: (item: QuarantineItem) => void;
}) {
  return (
    <div className="page">
      <PageHead title="Quarantine">
        Harmful files RustShield has locked away. They can't open or run while they're here, so they can't harm your PC.
        Restore a file you know is safe, or delete it for good.
      </PageHead>
      <section className="card">
        {items.length === 0 ? (
          <Empty
            icon={icons.shieldCheck}
            title="Quarantine is empty"
            text="When RustShield finds a harmful file, it locks it away here."
          />
        ) : (
          <div className="list">
            {items.map((item) => (
              <QuarantineRow key={item.id} item={item} onRestore={onRestore} onDelete={onDelete} />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
