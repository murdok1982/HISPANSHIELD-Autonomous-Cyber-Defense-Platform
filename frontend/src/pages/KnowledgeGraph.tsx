import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { GitBranch, Layers, Plus, RefreshCw, Share2, TriangleAlert } from "lucide-react";
import { api, errorMessage, type Page } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { formatDateTime } from "../lib/format";
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  Field,
  Input,
  Kpi,
  Modal,
  PageHeader,
  PageSkeleton,
  SearchInput,
  Select,
  Textarea,
  useToast,
  type Column,
} from "../components/ui";

interface Stats {
  entities: number;
  relationships_active: number;
  relationships_total: number;
  by_entity_type: Record<string, number>;
  by_relation_type: Record<string, number>;
  without_evidence: number;
  low_confidence: number;
  contradictions: number;
  stale_entities: number;
}

interface Entity {
  id: string;
  entity_type: string;
  entity_key: string;
  label: string;
  properties: Record<string, unknown>;
  confidence: number;
  revision: number;
  first_seen: string;
  last_seen: string;
  valid_from: string;
  valid_to: string | null;
}

interface Relationship {
  id: string;
  source_entity_id: string;
  target_entity_id: string;
  relation_type: string;
  polarity: string;
  confidence: number;
  evidence_refs: Record<string, unknown>[];
  version: number;
  valid_from: string;
  valid_to: string | null;
}

interface EntityDetail extends Entity {
  aliases: { alias_type: string; alias_value: string; created_at: string }[];
  revisions: { revision: number; label: string; superseded_at: string }[];
  relationships: Relationship[];
}

interface Contradiction {
  source_entity_id: string;
  target_entity_id: string;
  relation_type: string;
  assert_confidence: number;
  deny_confidence: number;
  overlap_from: string;
}

interface Projection {
  entities_created: number;
  entities_updated: number;
  relationships_created: number;
  relationships_updated: number;
  skipped: number;
  per_source: Record<string, number>;
}

const ENTITY_TYPES = ["asset", "vulnerability", "incident", "indicator", "threat_actor", "campaign", "technique", "software", "cloud_resource", "iot_device", "ot_device", "user", "organization", "event", "alert"];

const COPY = {
  es: {
    eyebrow: "Inteligencia · Relaciones",
    title: "Grafo temporal de conocimiento",
    subtitle: "Entidades resueltas y relaciones versionadas con validez temporal, procedencia y conflictos explícitos.",
    refresh: "Actualizar",
    project: "Proyectar inventario",
    projections: "Proyección completada",
    projectError: "No se pudo proyectar el inventario",
    entities: "Entidades",
    relations: "Relaciones activas",
    contradictions: "Contradicciones",
    evidenceGap: "Relaciones sin evidencia",
    stale: "Entidades expiradas",
    search: "Buscar entidad…",
    allTypes: "Todos los tipos",
    addEntity: "Añadir entidad",
    entityType: "Tipo",
    entityKey: "Clave estable",
    entityKeyHint: "Ej. asset:UUID, cve:CVE-2026-1234, incident:UUID",
    label: "Etiqueta",
    confidence: "Confianza (0–1)",
    properties: "Propiedades JSON",
    invalidJson: "JSON inválido",
    created: "Entidad registrada",
    createError: "No se pudo registrar la entidad",
    detail: "Detalle de entidad",
    history: "Historial de revisiones",
    aliases: "Alias",
    relationships: "Relaciones",
    noRelationships: "Sin relaciones registradas.",
    evidence: "Evidencia",
    version: "Versión",
    valid: "Vigencia",
    emptyEntities: "Sin entidades",
    emptyEntitiesDesc: "Proyecta el inventario existente o añade una entidad manual.",
    contradictionTitle: "Contradicciones deterministas",
    contradictionBody: "Una relación afirmada y otra negada para el mismo par y tipo con vigencia solapada.",
    noContradictions: "No hay contradicciones activas.",
    coverage: "Cobertura por tipo",
    relationCoverage: "Cobertura por relación",
    projectSources: "Fuentes",
    projectHint: "Idempotente; no duplica entidades ni relaciones existentes.",
  },
  en: {
    eyebrow: "Intelligence · Relationships",
    title: "Temporal knowledge graph",
    subtitle: "Resolved entities and versioned relationships with temporal validity, provenance and explicit conflicts.",
    refresh: "Refresh",
    project: "Project inventory",
    projections: "Projection complete",
    projectError: "Inventory projection failed",
    entities: "Entities",
    relations: "Active relationships",
    contradictions: "Contradictions",
    evidenceGap: "Relationships without evidence",
    stale: "Expired entities",
    search: "Search entity…",
    allTypes: "All types",
    addEntity: "Add entity",
    entityType: "Type",
    entityKey: "Stable key",
    entityKeyHint: "e.g. asset:UUID, cve:CVE-2026-1234, incident:UUID",
    label: "Label",
    confidence: "Confidence (0–1)",
    properties: "Properties JSON",
    invalidJson: "Invalid JSON",
    created: "Entity recorded",
    createError: "Could not record entity",
    detail: "Entity detail",
    history: "Revision history",
    aliases: "Aliases",
    relationships: "Relationships",
    noRelationships: "No relationships recorded.",
    evidence: "Evidence",
    version: "Version",
    valid: "Validity",
    emptyEntities: "No entities",
    emptyEntitiesDesc: "Project the existing inventory or add a manual entity.",
    contradictionTitle: "Deterministic contradictions",
    contradictionBody: "An asserted and a denied relationship for the same pair and type with overlapping validity.",
    noContradictions: "No active contradictions.",
    coverage: "Coverage by type",
    relationCoverage: "Coverage by relation",
    projectSources: "Sources",
    projectHint: "Idempotent; existing entities and relationships are not duplicated.",
  },
};

export function KnowledgeGraphPage() {
  const { lang } = useI18n();
  const copy = COPY[lang];
  const toast = useToast();
  const queryClient = useQueryClient();
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [page, setPage] = useState(1);
  const [createOpen, setCreateOpen] = useState(false);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [draft, setDraft] = useState({ entity_type: "asset", entity_key: "", label: "", confidence: "0.8", properties: "{}" });
  const [jsonError, setJsonError] = useState("");

  const stats = useQuery({ queryKey: ["graph", "stats"], queryFn: () => api.get<Stats>("/graph/stats") });
  const entities = useQuery({
    queryKey: ["graph", "entities", q, type, page],
    queryFn: () => api.get<Page<Entity>>("/graph/entities", { q: q || undefined, entity_type: type || undefined, page, page_size: 25 }),
  });
  const contradictions = useQuery({ queryKey: ["graph", "contradictions"], queryFn: () => api.get<Contradiction[]>("/graph/contradictions") });
  const detail = useQuery({
    queryKey: ["graph", "entity", detailId],
    queryFn: () => api.get<EntityDetail>(`/graph/entities/${detailId}`),
    enabled: Boolean(detailId),
  });

  const project = useMutation({
    mutationFn: () => api.post<Projection>("/graph/project", { sources: ["assets", "vulnerabilities", "incidents", "indicators"], limit: 1000 }),
    onSuccess: (result) => {
      toast.push(`${copy.projections}: +${result.entities_created} entidades, +${result.relationships_created} relaciones`, "success");
      queryClient.invalidateQueries({ queryKey: ["graph"] });
    },
    onError: (error) => toast.push(`${copy.projectError}: ${errorMessage(error)}`, "error"),
  });

  const create = useMutation({
    mutationFn: () => {
      let properties: Record<string, unknown>;
      try {
        properties = JSON.parse(draft.properties || "{}") as Record<string, unknown>;
      } catch {
        throw new Error(copy.invalidJson);
      }
      return api.post<Entity>("/graph/entities", {
        entity_type: draft.entity_type,
        entity_key: draft.entity_key.trim(),
        label: draft.label.trim(),
        confidence: Number(draft.confidence),
        properties,
        provenance: { source: "analyst_ui" },
      });
    },
    onSuccess: () => {
      toast.push(copy.created, "success");
      setCreateOpen(false);
      setDraft({ entity_type: "asset", entity_key: "", label: "", confidence: "0.8", properties: "{}" });
      setJsonError("");
      queryClient.invalidateQueries({ queryKey: ["graph"] });
    },
    onError: (error) => {
      setJsonError(errorMessage(error));
      toast.push(`${copy.createError}: ${errorMessage(error)}`, "error");
    },
  });

  const relationNames = useMemo(() => Object.entries(stats.data?.by_relation_type ?? {}), [stats.data]);

  if (stats.isLoading && !stats.data) return <PageSkeleton />;
  if (stats.error) {
    return (
      <div>
        <PageHeader eyebrow={copy.eyebrow} title={copy.title} subtitle={copy.subtitle} />
        <ErrorBanner message={errorMessage(stats.error)} onRetry={() => stats.refetch()} />
      </div>
    );
  }
  const data = stats.data;

  const columns: Column<Entity>[] = [
    { key: "label", header: copy.label, render: (row) => <div><div style={{ fontWeight: 600 }}>{row.label}</div><div className="mono muted" style={{ fontSize: 11 }}>{row.entity_key}</div></div> },
    { key: "type", header: copy.entityType, render: (row) => <Badge>{row.entity_type}</Badge> },
    { key: "confidence", header: copy.confidence, render: (row) => `${Math.round(row.confidence * 100)}%` },
    { key: "revision", header: copy.version, render: (row) => `v${row.revision}` },
    { key: "seen", header: copy.valid, render: (row) => <span className="mono" style={{ fontSize: 11 }}>{formatDateTime(row.last_seen)}</span> },
    { key: "status", header: "", render: (row) => row.valid_to ? <Badge tone="warning">expired</Badge> : <Badge tone="success">active</Badge> },
  ];

  return (
    <div>
      <PageHeader
        eyebrow={copy.eyebrow}
        title={copy.title}
        subtitle={copy.subtitle}
        actions={
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Button icon={RefreshCw} onClick={() => { stats.refetch(); entities.refetch(); contradictions.refetch(); }}>{copy.refresh}</Button>
            <Button icon={Share2} loading={project.isPending} onClick={() => project.mutate()}>{copy.project}</Button>
            <Button variant="primary" icon={Plus} onClick={() => setCreateOpen(true)}>{copy.addEntity}</Button>
          </div>
        }
      />

      {data ? (
        <div className="grid kpi-grid" style={{ marginBottom: 16 }}>
          <Kpi label={copy.entities} value={data.entities.toLocaleString()} icon={Layers} />
          <Kpi label={copy.relations} value={data.relationships_active.toLocaleString()} icon={GitBranch} />
          <Kpi label={copy.contradictions} value={data.contradictions} tone={data.contradictions ? "danger" : "success"} icon={TriangleAlert} />
          <Kpi label={copy.evidenceGap} value={data.without_evidence} tone={data.without_evidence ? "warning" : "success"} icon={Share2} />
          <Kpi label={copy.stale} value={data.stale_entities} tone={data.stale_entities ? "warning" : "neutral"} icon={Layers} />
        </div>
      ) : null}

      <div className="grid" style={{ gridTemplateColumns: "minmax(0, 2fr) minmax(280px, 1fr)", gap: 16, marginBottom: 16 }}>
        <Card
          title={copy.contradictionTitle}
          actions={<Badge tone={contradictions.data?.length ? "danger" : "success"}>{contradictions.data?.length ?? 0}</Badge>}
        >
          <p className="muted" style={{ fontSize: 12.5, marginBottom: 10 }}>{copy.contradictionBody}</p>
          {contradictions.error ? <ErrorBanner message={errorMessage(contradictions.error)} onRetry={() => contradictions.refetch()} /> : null}
          {contradictions.data?.length ? (
            <ul className="list-reset" style={{ display: "grid", gap: 8 }}>
              {contradictions.data.slice(0, 5).map((item) => (
                <li key={`${item.source_entity_id}-${item.target_entity_id}-${item.relation_type}`} className="card card-pad" style={{ padding: 12 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                    <strong className="mono" style={{ fontSize: 11.5 }}>{item.relation_type}</strong>
                    <Badge tone="danger">assert {Math.round(item.assert_confidence * 100)}% / deny {Math.round(item.deny_confidence * 100)}%</Badge>
                  </div>
                  <div className="mono muted" style={{ fontSize: 10.5, marginTop: 6 }}>{item.source_entity_id} → {item.target_entity_id}</div>
                </li>
              ))}
            </ul>
          ) : <EmptyState title={copy.noContradictions} />}
        </Card>
        <Card title={copy.relationCoverage}>
          {relationNames.length ? (
            <div style={{ display: "grid", gap: 6 }}>
              {relationNames.map(([name, count]) => (
                <div key={name} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                  <span className="mono" style={{ fontSize: 11.5 }}>{name}</span>
                  <Badge>{count}</Badge>
                </div>
              ))}
            </div>
          ) : <EmptyState title={copy.noRelationships} />}
        </Card>
      </div>

      <Card
        title={copy.entities}
        actions={
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <SearchInput value={q} onChange={(value) => { setQ(value); setPage(1); }} placeholder={copy.search} />
            <Select value={type} onChange={(event) => { setType(event.target.value); setPage(1); }} aria-label={copy.entityType} style={{ width: 170 }}>
              <option value="">{copy.allTypes}</option>
              {ENTITY_TYPES.map((item) => <option key={item} value={item}>{item}</option>)}
            </Select>
          </div>
        }
      >
        <DataTable
          columns={columns}
          rows={entities.data?.items}
          rowKey={(row) => row.id}
          loading={entities.isLoading}
          onRowClick={(row) => setDetailId(row.id)}
          error={entities.error ? <ErrorBanner message={errorMessage(entities.error)} onRetry={() => entities.refetch()} /> : undefined}
          empty={<EmptyState title={copy.emptyEntities} description={copy.emptyEntitiesDesc} action={<Button variant="primary" icon={Share2} onClick={() => project.mutate()}>{copy.project}</Button>} />}
        />
        {entities.data && entities.data.meta.pages > 1 ? (
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 12 }}>
            <span className="muted" style={{ fontSize: 12 }}>{entities.data.meta.total} · {copy.entities}</span>
            <div style={{ display: "flex", gap: 6 }}>
              <Button size="sm" disabled={page <= 1} onClick={() => setPage((value) => value - 1)}>←</Button>
              <span className="mono" style={{ alignSelf: "center", fontSize: 12 }}>{page}/{entities.data.meta.pages}</span>
              <Button size="sm" disabled={page >= entities.data.meta.pages} onClick={() => setPage((value) => value + 1)}>→</Button>
            </div>
          </div>
        ) : null}
      </Card>

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title={copy.addEntity} size="lg" footer={
        <>
          <Button variant="ghost" onClick={() => setCreateOpen(false)}>Cancel</Button>
          <Button variant="primary" icon={Plus} loading={create.isPending} disabled={!draft.entity_key || !draft.label} onClick={() => create.mutate()}>{copy.addEntity}</Button>
        </>
      }>
        <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
          <Field label={copy.entityType}>
            <Select value={draft.entity_type} onChange={(event) => setDraft({ ...draft, entity_type: event.target.value })}>
              {ENTITY_TYPES.map((item) => <option key={item} value={item}>{item}</option>)}
            </Select>
          </Field>
          <Field label={copy.entityKey} hint={copy.entityKeyHint}>
            <Input value={draft.entity_key} onChange={(event) => setDraft({ ...draft, entity_key: event.target.value })} placeholder="asset:uuid" />
          </Field>
          <Field label={copy.label}>
            <Input value={draft.label} onChange={(event) => setDraft({ ...draft, label: event.target.value })} />
          </Field>
          <Field label={copy.confidence}>
            <Input type="number" min={0} max={1} step={0.05} value={draft.confidence} onChange={(event) => setDraft({ ...draft, confidence: event.target.value })} />
          </Field>
        </div>
        <Field label={copy.properties} hint={jsonError || undefined}>
          <Textarea rows={6} value={draft.properties} onChange={(event) => setDraft({ ...draft, properties: event.target.value })} className="mono" />
        </Field>
      </Modal>

      <Modal open={Boolean(detailId)} onClose={() => setDetailId(null)} title={detail.data?.label ?? copy.detail} size="lg">
        {detail.isLoading ? <PageSkeleton /> : detail.error ? <ErrorBanner message={errorMessage(detail.error)} onRetry={() => detail.refetch()} /> : detail.data ? (
          <div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
              <Badge>{detail.data.entity_type}</Badge>
              <Badge tone="neutral">v{detail.data.revision}</Badge>
              <Badge tone={detail.data.valid_to ? "warning" : "success"}>{detail.data.valid_to ? "expired" : "active"}</Badge>
              <Badge tone="neutral">{Math.round(detail.data.confidence * 100)}%</Badge>
            </div>
            <div className="mono muted" style={{ fontSize: 11.5, marginBottom: 12 }}>{detail.data.entity_key}</div>
            <pre className="code-block" style={{ maxHeight: 180, overflow: "auto" }}>{JSON.stringify(detail.data.properties, null, 2)}</pre>
            <h3 style={{ margin: "16px 0 8px", fontSize: 13 }}>{copy.relationships}</h3>
            {detail.data.relationships.length ? (
              <div className="table-wrap">
                <table className="data">
                  <thead><tr><th>{copy.relationships}</th><th>{copy.version}</th><th>{copy.evidence}</th><th>{copy.valid}</th></tr></thead>
                  <tbody>
                    {detail.data.relationships.map((relationship) => (
                      <tr key={relationship.id}>
                        <td><Badge tone={relationship.polarity === "denies" ? "danger" : "neutral"}>{relationship.relation_type}</Badge></td>
                        <td className="mono">v{relationship.version}</td>
                        <td>{relationship.evidence_refs.length}</td>
                        <td className="mono" style={{ fontSize: 11 }}>{formatDateTime(relationship.valid_from)}{relationship.valid_to ? ` → ${formatDateTime(relationship.valid_to)}` : " →"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <EmptyState title={copy.noRelationships} />}
            {detail.data.revisions.length ? (
              <>
                <h3 style={{ margin: "16px 0 8px", fontSize: 13 }}>{copy.history}</h3>
                <ul className="list-reset" style={{ display: "grid", gap: 6 }}>
                  {detail.data.revisions.map((revision) => (
                    <li key={revision.revision} style={{ display: "flex", justifyContent: "space-between", gap: 8, fontSize: 12 }}>
                      <span>v{revision.revision} · {revision.label}</span>
                      <span className="muted">{formatDateTime(revision.superseded_at)}</span>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
