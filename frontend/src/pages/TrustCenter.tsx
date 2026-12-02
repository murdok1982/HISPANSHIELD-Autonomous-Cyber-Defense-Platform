import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, FileCheck2, Link2, RefreshCw, ShieldCheck } from "lucide-react";
import { api, errorMessage } from "../lib/api";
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
  Select,
  useToast,
  type Column,
} from "../components/ui";

interface TrustSummary {
  organization_id: string;
  generated_at: string;
  audit: {
    chain_valid: boolean;
    checked: number;
    checkpoints: number;
    anchors: number;
    verified_anchors: number;
    hmac_configured: boolean;
    key_id: string;
  };
  security: {
    debug: boolean;
    rate_limit_enabled: boolean;
    audit_require_hmac: boolean;
    cookie_secure: boolean;
    openapi_exposed: boolean;
    allowed_origins: number;
    environment: string;
  };
  build: {
    version: string;
    python_version: string;
    migration_current: string | null;
    migration_head: string | null;
    migration_current_matches_head: boolean;
    sbom_artifacts: string[];
    mounted_domains: number;
  };
  dependencies: Record<string, string>;
  disclaimer: string;
}

interface Checkpoint {
  format: string;
  checkpoint_id: string;
  head_hash: string;
  record_count: number;
  key_id: string;
  signature: string;
  created_at: string;
  payload_sha256: string;
}

interface Anchor {
  id: string;
  checkpoint_id: string;
  anchor_type: string;
  external_id: string;
  payload_sha256: string;
  status: string;
  anchored_by: string | null;
  anchored_at: string;
  verified_at: string | null;
  verified_by: string | null;
}

const COPY = {
  es: {
    eyebrow: "Gobierno · Integridad",
    title: "Centro de confianza",
    subtitle: "Integridad de auditoría, anclaje externo, procedencia de compilación y estado de cadena de suministro.",
    refresh: "Actualizar",
    chain: "Cadena de auditoría",
    chainOk: "Válida",
    chainBad: "Divergente",
    checkpoints: "Checkpoints firmados",
    anchors: "Anclajes externos",
    verified: "Anclajes verificados",
    schema: "Esquema de base de datos",
    schemaOk: "Actualizado",
    schemaPending: "Pendiente de migración",
    auditTitle: "Custodia de claves y verificación",
    auditBody: "La cadena se recalcula con HMAC versionado. Un anclaje externo registra el hash canónico del checkpoint; la plataforma no puede inspeccionar el almacenamiento externo.",
    keyId: "Key ID",
    hmac: "HMAC configurado",
    checked: "Registros verificados",
    buildTitle: "Procedencia de compilación",
    version: "Versión",
    python: "Python",
    migration: "Migración actual",
    head: "Cabeza esperada",
    domains: "Dominios montados",
    sbom: "Artefactos SBOM",
    dependencies: "Dependencias y cadena de suministro",
    checkpointsTitle: "Checkpoints exportables",
    checkpointsHint: "Selecciona un checkpoint para anclarlo en un almacenamiento WORM, fichero o ledger externo.",
    exportTitle: "Payload canónico",
    createAnchor: "Anclar checkpoint",
    anchorType: "Tipo de anclaje",
    externalId: "Identificador externo",
    externalIdHint: "Ej. worm://bucket/2026/checkpoint.json",
    payloadHash: "SHA-256 del payload",
    payloadHashHint: "Se calcula desde el checkpoint; no se acepta un hash arbitrario.",
    note: "Nota",
    anchorsTitle: "Anclajes registrados",
    verify: "Verificar",
    verifiedStatus: "Verificado",
    anchorCreated: "Anclaje registrado",
    anchorVerified: "Anclaje verificado",
    anchorMismatch: "El anclaje no coincide con el checkpoint",
    anchorError: "No se pudo registrar o verificar el anclaje",
    emptyCheckpoints: "Sin checkpoints",
    emptyCheckpointsDesc: "Crea un checkpoint firmado desde el centro de auditoría antes de anclar.",
    emptyAnchors: "Sin anclajes externos",
    emptyAnchorsDesc: "Exporta un checkpoint y registra su hash en el almacenamiento de custodia.",
    disclaimer: "Esta vista aporta evidencia operativa; no es una opinión de auditoría independiente.",
    unknown: "Desconocido",
    no: "No",
    yes: "Sí",
  },
  en: {
    eyebrow: "Governance · Integrity",
    title: "Trust center",
    subtitle: "Audit integrity, external anchoring, build provenance and supply-chain status.",
    refresh: "Refresh",
    chain: "Audit chain",
    chainOk: "Valid",
    chainBad: "Divergent",
    checkpoints: "Signed checkpoints",
    anchors: "External anchors",
    verified: "Verified anchors",
    schema: "Database schema",
    schemaOk: "Up to date",
    schemaPending: "Migration pending",
    auditTitle: "Key custody and verification",
    auditBody: "The chain is recomputed with versioned HMAC. External anchoring records the canonical checkpoint hash; the platform cannot inspect the external store.",
    keyId: "Key ID",
    hmac: "HMAC configured",
    checked: "Records verified",
    buildTitle: "Build provenance",
    version: "Version",
    python: "Python",
    migration: "Current migration",
    head: "Expected head",
    domains: "Mounted domains",
    sbom: "SBOM artefacts",
    dependencies: "Dependencies and supply chain",
    checkpointsTitle: "Exportable checkpoints",
    checkpointsHint: "Select a checkpoint to anchor it in WORM, file or ledger storage.",
    exportTitle: "Canonical payload",
    createAnchor: "Anchor checkpoint",
    anchorType: "Anchor type",
    externalId: "External identifier",
    externalIdHint: "e.g. worm://bucket/2026/checkpoint.json",
    payloadHash: "Payload SHA-256",
    payloadHashHint: "Calculated from the checkpoint; arbitrary hashes are rejected.",
    note: "Note",
    anchorsTitle: "Registered anchors",
    verify: "Verify",
    verifiedStatus: "Verified",
    anchorCreated: "Anchor recorded",
    anchorVerified: "Anchor verified",
    anchorMismatch: "Anchor does not match the checkpoint",
    anchorError: "Could not record or verify the anchor",
    emptyCheckpoints: "No checkpoints",
    emptyCheckpointsDesc: "Create a signed checkpoint from the audit center before anchoring.",
    emptyAnchors: "No external anchors",
    emptyAnchorsDesc: "Export a checkpoint and record its hash in custody storage.",
    disclaimer: "This view provides operational evidence; it is not an independent audit opinion.",
    unknown: "Unknown",
    no: "No",
    yes: "Yes",
  },
};

export function TrustCenterPage() {
  const { lang } = useI18n();
  const copy = COPY[lang];
  const toast = useToast();
  const queryClient = useQueryClient();
  const [selected, setSelected] = useState<Checkpoint | null>(null);
  const [anchorType, setAnchorType] = useState("worm");
  const [externalId, setExternalId] = useState("");
  const [note, setNote] = useState("");

  const summary = useQuery({ queryKey: ["trust", "summary"], queryFn: () => api.get<TrustSummary>("/trust/summary") });
  const checkpoints = useQuery({ queryKey: ["trust", "checkpoints"], queryFn: () => api.get<Checkpoint[]>("/trust/checkpoints") });
  const anchors = useQuery({ queryKey: ["trust", "anchors"], queryFn: () => api.get<Anchor[]>("/trust/anchors") });

  const createAnchor = useMutation({
    mutationFn: (checkpoint: Checkpoint) =>
      api.post<Anchor>("/trust/anchors", {
        checkpoint_id: checkpoint.checkpoint_id,
        anchor_type: anchorType,
        external_id: externalId.trim(),
        payload_sha256: checkpoint.payload_sha256,
        note: note.trim() || null,
      }),
    onSuccess: () => {
      toast.push(copy.anchorCreated, "success");
      setSelected(null);
      setExternalId("");
      setNote("");
      queryClient.invalidateQueries({ queryKey: ["trust"] });
    },
    onError: (error) => toast.push(`${copy.anchorError}: ${errorMessage(error)}`, "error"),
  });

  const verifyAnchor = useMutation({
    mutationFn: (anchor: Anchor) => api.post<Anchor>(`/trust/anchors/${anchor.id}/verify`, { payload_sha256: anchor.payload_sha256 }),
    onSuccess: (result) => {
      toast.push(result.status === "verified" ? copy.anchorVerified : copy.anchorMismatch, result.status === "verified" ? "success" : "error");
      queryClient.invalidateQueries({ queryKey: ["trust"] });
    },
    onError: (error) => toast.push(`${copy.anchorError}: ${errorMessage(error)}`, "error"),
  });

  if (summary.isLoading && !summary.data) return <PageSkeleton />;
  if (summary.error) {
    return (
      <div>
        <PageHeader eyebrow={copy.eyebrow} title={copy.title} subtitle={copy.subtitle} />
        <ErrorBanner message={errorMessage(summary.error)} onRetry={() => summary.refetch()} />
      </div>
    );
  }
  const data = summary.data as TrustSummary;
  if (!data) return null;

  const checkpointColumns: Column<Checkpoint>[] = [
    { key: "created", header: copy.checkpoints, render: (row) => <span className="mono">{formatDateTime(row.created_at)}</span> },
    { key: "count", header: copy.checked, render: (row) => row.record_count.toLocaleString() },
    { key: "head", header: "Head", render: (row) => <span className="mono" title={row.head_hash}>{row.head_hash.slice(0, 14)}…</span> },
    { key: "hash", header: "Payload", render: (row) => <span className="mono" title={row.payload_sha256}>{row.payload_sha256.slice(0, 14)}…</span> },
    { key: "actions", header: "", align: "right", render: (row) => <Button size="sm" icon={Link2} onClick={() => setSelected(row)}>{copy.createAnchor}</Button> },
  ];

  const anchorColumns: Column<Anchor>[] = [
    { key: "external", header: copy.externalId, render: (row) => <span className="mono">{row.external_id}</span> },
    { key: "type", header: copy.anchorType, render: (row) => <Badge>{row.anchor_type}</Badge> },
    { key: "status", header: copy.anchorsTitle, render: (row) => <Badge tone={row.status === "verified" ? "success" : row.status === "mismatch" || row.status === "failed" ? "danger" : "warning"}>{row.status}</Badge> },
    { key: "at", header: copy.anchors, render: (row) => formatDateTime(row.anchored_at) },
    { key: "verified", header: copy.verified, render: (row) => (row.verified_at ? formatDateTime(row.verified_at) : "—") },
    { key: "actions", header: "", align: "right", render: (row) => <Button size="sm" variant="ghost" icon={BadgeCheck} loading={verifyAnchor.isPending} onClick={() => verifyAnchor.mutate(row)}>{copy.verify}</Button> },
  ];

  return (
    <div>
      <PageHeader
        eyebrow={copy.eyebrow}
        title={copy.title}
        subtitle={copy.subtitle}
        actions={<Button icon={RefreshCw} onClick={() => { summary.refetch(); checkpoints.refetch(); anchors.refetch(); }}>{copy.refresh}</Button>}
      />

      <div className="grid kpi-grid" style={{ marginBottom: 16 }}>
        <Kpi label={copy.chain} value={data.audit.chain_valid ? copy.chainOk : copy.chainBad} tone={data.audit.chain_valid ? "success" : "danger"} icon={ShieldCheck} />
        <Kpi label={copy.checkpoints} value={data.audit.checkpoints} icon={FileCheck2} />
        <Kpi label={copy.anchors} value={data.audit.anchors} icon={Link2} />
        <Kpi label={copy.verified} value={data.audit.verified_anchors} tone={data.audit.verified_anchors === data.audit.anchors && data.audit.anchors > 0 ? "success" : "neutral"} icon={BadgeCheck} />
        <Kpi label={copy.schema} value={data.build.migration_current_matches_head ? copy.schemaOk : copy.schemaPending} tone={data.build.migration_current_matches_head ? "success" : "warning"} icon={ShieldCheck} />
      </div>

      <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", marginBottom: 16 }}>
        <Card title={copy.auditTitle}>
          <p className="muted" style={{ fontSize: 12.5, lineHeight: 1.6 }}>{copy.auditBody}</p>
          <dl className="kv" style={{ marginTop: 12 }}>
            <div><dt>{copy.keyId}</dt><dd className="mono">{data.audit.key_id}</dd></div>
            <div><dt>{copy.hmac}</dt><dd>{data.audit.hmac_configured ? copy.yes : copy.no}</dd></div>
            <div><dt>{copy.checked}</dt><dd>{data.audit.checked.toLocaleString()}</dd></div>
            <div><dt>{copy.chain}</dt><dd>{data.audit.chain_valid ? copy.chainOk : copy.chainBad}</dd></div>
          </dl>
          <p className="muted" style={{ fontSize: 11.5, marginTop: 12 }}>{copy.disclaimer}</p>
        </Card>
        <Card title={copy.buildTitle}>
          <dl className="kv">
            <div><dt>{copy.version}</dt><dd className="mono">{data.build.version}</dd></div>
            <div><dt>{copy.python}</dt><dd className="mono">{data.build.python_version}</dd></div>
            <div><dt>{copy.migration}</dt><dd className="mono">{data.build.migration_current ?? copy.unknown}</dd></div>
            <div><dt>{copy.head}</dt><dd className="mono">{data.build.migration_head ?? copy.unknown}</dd></div>
            <div><dt>{copy.domains}</dt><dd>{data.build.mounted_domains}</dd></div>
            <div><dt>{copy.sbom}</dt><dd>{data.build.sbom_artifacts.length ? data.build.sbom_artifacts.join(", ") : copy.unknown}</dd></div>
          </dl>
          <div style={{ marginTop: 12, display: "flex", gap: 6, flexWrap: "wrap" }}>
            {Object.entries(data.dependencies).map(([name, value]) => (
              <Badge key={name} tone={value === "present" ? "success" : "neutral"}>{name}: {value}</Badge>
            ))}
          </div>
        </Card>
      </div>

      <Card title={copy.checkpointsTitle} actions={<Badge>{checkpoints.data?.length ?? 0}</Badge>}>
        <p className="muted" style={{ fontSize: 12.5, marginBottom: 12 }}>{copy.checkpointsHint}</p>
        <DataTable
          columns={checkpointColumns}
          rows={checkpoints.data}
          rowKey={(row) => row.checkpoint_id}
          loading={checkpoints.isLoading}
          error={checkpoints.error ? <ErrorBanner message={errorMessage(checkpoints.error)} onRetry={() => checkpoints.refetch()} /> : undefined}
          empty={<EmptyState title={copy.emptyCheckpoints} description={copy.emptyCheckpointsDesc} />}
        />
      </Card>

      <div style={{ height: 16 }} />

      <Card title={copy.anchorsTitle} actions={<Badge>{anchors.data?.length ?? 0}</Badge>}>
        <DataTable
          columns={anchorColumns}
          rows={anchors.data}
          rowKey={(row) => row.id}
          loading={anchors.isLoading}
          error={anchors.error ? <ErrorBanner message={errorMessage(anchors.error)} onRetry={() => anchors.refetch()} /> : undefined}
          empty={<EmptyState title={copy.emptyAnchors} description={copy.emptyAnchorsDesc} />}
        />
      </Card>

      <Modal
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={copy.exportTitle}
        footer={
          <>
            <Button variant="ghost" onClick={() => setSelected(null)}>{copy.no === "No" ? "Cancelar" : "Cancel"}</Button>
            <Button
              variant="primary"
              icon={Link2}
              loading={createAnchor.isPending}
              disabled={!externalId.trim()}
              onClick={() => selected && createAnchor.mutate(selected)}
            >
              {copy.createAnchor}
            </Button>
          </>
        }
      >
        {selected ? (
          <div>
            <Field label={copy.payloadHash} hint={copy.payloadHashHint}>
              <Input value={selected.payload_sha256} readOnly className="mono" />
            </Field>
            <Field label={copy.anchorType}>
              <Select value={anchorType} onChange={(event) => setAnchorType(event.target.value)}>
                {["worm", "file", "http", "ledger", "manual"].map((type) => <option key={type} value={type}>{type}</option>)}
              </Select>
            </Field>
            <Field label={copy.externalId} hint={copy.externalIdHint}>
              <Input value={externalId} onChange={(event) => setExternalId(event.target.value)} placeholder="worm://bucket/2026/checkpoint.json" />
            </Field>
            <Field label={copy.note}>
              <Input value={note} onChange={(event) => setNote(event.target.value)} maxLength={2000} />
            </Field>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
