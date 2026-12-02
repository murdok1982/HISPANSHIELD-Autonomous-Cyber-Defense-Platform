import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, CheckCircle2, Gavel, Plus, RefreshCw, ShieldCheck } from "lucide-react";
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
  Select,
  Tabs,
  useToast,
  type Column,
} from "../components/ui";

interface IntelSummary {
  nis2_total: number;
  nis2_overdue: number;
  ropa_total: number;
  ropa_active: number;
  ropa_review_overdue: number;
  dpia_total: number;
  dpia_approved: number;
  dpia_expired: number;
  evidence_expired: number;
  evidence_expiring_soon: number;
}

interface Nis2 {
  id: string;
  incident_id: string;
  status: string;
  authority: string | null;
  reference: string | null;
  detected_at: string;
  early_warning_due_at: string;
  notification_due_at: string;
  final_report_due_at: string;
  early_warning_overdue: boolean;
  notification_overdue: boolean;
  final_report_overdue: boolean;
  late: boolean;
}

interface Nis2Summary {
  total: number;
  by_status: Record<string, number>;
  early_warning_overdue: number;
  notification_overdue: number;
  final_report_overdue: number;
  late: number;
}

interface Incident {
  id: string;
  ref: string;
  title: string;
}

interface Ropa {
  id: string;
  name: string;
  lawful_basis: string;
  status: string;
  international_transfers: boolean;
  review_due_at: string | null;
}

interface Dpia {
  id: string;
  title: string;
  status: string;
  residual_risk: string;
  expires_at: string | null;
  expired: boolean;
  reviewed_by: string | null;
  approved_by: string | null;
}

interface EvidenceLink {
  link_id: string;
  assessment_id: string;
  control_code: string;
  evidence_title: string | null;
  verified: boolean;
  expires_at: string | null;
  status: string;
}

type Tab = "nis2" | "ropa" | "dpia" | "evidence";

const STAGES = ["early_warning", "notification", "final_report", "closed"];

const COPY = {
  es: {
    eyebrow: "Gobierno · Europa",
    title: "Inteligencia de cumplimiento",
    subtitle: "NIS2 con plazos 24/72h/mes, RoPA, DPIA con doble revisión y caducidad de evidencias. Soporte técnico, no certificación.",
    refresh: "Actualizar",
    nis2: "NIS2",
    ropa: "RoPA",
    dpia: "DPIA",
    evidence: "Evidencias",
    overdue: "Fuera de plazo",
    active: "Actividades activas",
    approved: "DPIA aprobadas",
    expiredEvidence: "Evidencias caducadas",
    expiring: "Caducan pronto",
    createTracker: "Nuevo tracker NIS2",
    incident: "Incidente",
    authority: "Autoridad",
    reference: "Referencia",
    advance: "Avanzar",
    nextStage: "Siguiente etapa",
    late: "Tarde",
    deadline24: "24h",
    deadline72: "72h",
    deadlineMonth: "1 mes",
    status: "Estado",
    detected: "Detectado",
    emptyNis2: "Sin trackers NIS2",
    emptyNis2Desc: "Crea el tracker de un incidente significativo para controlar los plazos legales.",
    emptyRopa: "Sin actividades de tratamiento",
    emptyRopaDesc: "El registro RoPA se gestiona desde la API de cumplimiento.",
    emptyDpia: "Sin DPIAs",
    emptyDpiaDesc: "Crea una DPIA para evaluar riesgos de un tratamiento.",
    emptyEvidence: "Sin evidencias",
    emptyEvidenceDesc: "Las evidencias de control aparecen al vincularlas en una evaluación.",
    name: "Nombre",
    basis: "Base jurídica",
    transfers: "Transferencias",
    review: "Revisión",
    submit: "Enviar a revisión",
    approve: "Aprobar",
    risk: "Riesgo residual",
    expires: "Caduca",
    yes: "Sí",
    no: "No",
    verify: "Verificar",
    created: "Tracker creado",
    advanced: "Etapa registrada",
    verified: "Evidencia verificada",
    decision: "Decisión registrada",
    error: "La operación falló",
    selectIncident: "Selecciona un incidente",
  },
  en: {
    eyebrow: "Governance · Europe",
    title: "Compliance intelligence",
    subtitle: "NIS2 with 24/72h/1-month deadlines, RoPA, two-review DPIA and evidence expiry. Technical support, not certification.",
    refresh: "Refresh",
    nis2: "NIS2",
    ropa: "RoPA",
    dpia: "DPIA",
    evidence: "Evidence",
    overdue: "Overdue",
    active: "Active activities",
    approved: "Approved DPIAs",
    expiredEvidence: "Expired evidence",
    expiring: "Expiring soon",
    createTracker: "New NIS2 tracker",
    incident: "Incident",
    authority: "Authority",
    reference: "Reference",
    advance: "Advance",
    nextStage: "Next stage",
    late: "Late",
    deadline24: "24h",
    deadline72: "72h",
    deadlineMonth: "1 month",
    status: "Status",
    detected: "Detected",
    emptyNis2: "No NIS2 trackers",
    emptyNis2Desc: "Create a tracker for a significant incident to control legal deadlines.",
    emptyRopa: "No processing activities",
    emptyRopaDesc: "The RoPA register is managed from the compliance API.",
    emptyDpia: "No DPIAs",
    emptyDpiaDesc: "Create a DPIA to assess processing risks.",
    emptyEvidence: "No evidence",
    emptyEvidenceDesc: "Control evidence appears when linked in an assessment.",
    name: "Name",
    basis: "Lawful basis",
    transfers: "Transfers",
    review: "Review",
    submit: "Submit for review",
    approve: "Approve",
    risk: "Residual risk",
    expires: "Expires",
    yes: "Yes",
    no: "No",
    verify: "Verify",
    created: "Tracker created",
    advanced: "Stage recorded",
    verified: "Evidence verified",
    decision: "Decision recorded",
    error: "Operation failed",
    selectIncident: "Select an incident",
  },
};

export function ComplianceIntelPage() {
  const { lang } = useI18n();
  const copy = COPY[lang];
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<Tab>("nis2");
  const [trackerOpen, setTrackerOpen] = useState(false);
  const [draft, setDraft] = useState({ incident_id: "", authority: "", reference: "" });

  const summary = useQuery({ queryKey: ["compliance-intel", "summary"], queryFn: () => api.get<IntelSummary>("/compliance/intel/summary") });
  const nis2 = useQuery({ queryKey: ["compliance-intel", "nis2"], queryFn: () => api.get<Page<Nis2>>("/compliance/nis2/notifications", { page_size: 100 }) });
  const nis2Summary = useQuery({ queryKey: ["compliance-intel", "nis2-summary"], queryFn: () => api.get<Nis2Summary>("/compliance/nis2/summary") });
  const ropa = useQuery({ queryKey: ["compliance-intel", "ropa"], queryFn: () => api.get<Page<Ropa>>("/compliance/ropa", { page_size: 100 }) });
  const dpia = useQuery({ queryKey: ["compliance-intel", "dpia"], queryFn: () => api.get<Page<Dpia>>("/compliance/dpia", { page_size: 100 }) });
  const evidence = useQuery({ queryKey: ["compliance-intel", "evidence"], queryFn: () => api.get<EvidenceLink[]>("/compliance/evidence-expiry") });
  const incidents = useQuery({ queryKey: ["compliance-intel", "incidents"], queryFn: () => api.get<Page<Incident>>("/incidents", { page_size: 100 }) });

  const createTracker = useMutation({
    mutationFn: () => api.post<Nis2>("/compliance/nis2/notifications", {
      incident_id: draft.incident_id,
      authority: draft.authority.trim() || null,
      reference: draft.reference.trim() || null,
    }),
    onSuccess: () => { toast.push(copy.created, "success"); setTrackerOpen(false); queryClient.invalidateQueries({ queryKey: ["compliance-intel"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const advance = useMutation({
    mutationFn: ({ tracker, stage }: { tracker: Nis2; stage: string }) => api.post(`/compliance/nis2/notifications/${tracker.id}/advance`, { stage }),
    onSuccess: () => { toast.push(copy.advanced, "success"); queryClient.invalidateQueries({ queryKey: ["compliance-intel"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const verifyEvidence = useMutation({
    mutationFn: (link: EvidenceLink) => api.post(`/compliance/evidence-links/${link.link_id}/verify`, { verified: true }),
    onSuccess: () => { toast.push(copy.verified, "success"); queryClient.invalidateQueries({ queryKey: ["compliance-intel"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const decideDpia = useMutation({
    mutationFn: ({ row, decision }: { row: Dpia; decision: string }) => api.post(`/compliance/dpia/${row.id}/decision`, { decision }),
    onSuccess: () => { toast.push(copy.decision, "success"); queryClient.invalidateQueries({ queryKey: ["compliance-intel"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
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
  const data = summary.data as IntelSummary;
  const nextStage = (status: string) => STAGES[STAGES.indexOf(status) + 1] ?? null;

  const nis2Columns: Column<Nis2>[] = [
    { key: "incident", header: copy.incident, render: (row) => <span className="mono">{incidents.data?.items.find((item) => item.id === row.incident_id)?.ref ?? row.incident_id.slice(0, 8)}</span> },
    { key: "status", header: copy.status, render: (row) => <Badge tone={row.status === "closed" ? "success" : row.late ? "danger" : "warning"}>{row.status}{row.late ? " · late" : ""}</Badge> },
    { key: "24", header: copy.deadline24, render: (row) => <span className={row.early_warning_overdue ? "text-danger" : ""}>{formatDateTime(row.early_warning_due_at)}</span> },
    { key: "72", header: copy.deadline72, render: (row) => <span className={row.notification_overdue ? "text-danger" : ""}>{formatDateTime(row.notification_due_at)}</span> },
    { key: "month", header: copy.deadlineMonth, render: (row) => <span className={row.final_report_overdue ? "text-danger" : ""}>{formatDateTime(row.final_report_due_at)}</span> },
    {
      key: "actions",
      header: "",
      align: "right",
      render: (row) => {
        const stage = nextStage(row.status);
        return stage ? <Button size="sm" loading={advance.isPending} onClick={() => advance.mutate({ tracker: row, stage })}>{copy.advance}: {stage}</Button> : <Badge tone="success">closed</Badge>;
      },
    },
  ];

  const ropaColumns: Column<Ropa>[] = [
    { key: "name", header: copy.name, render: (row) => <strong>{row.name}</strong> },
    { key: "basis", header: copy.basis, render: (row) => <Badge>{row.lawful_basis}</Badge> },
    { key: "status", header: copy.status, render: (row) => <Badge tone={row.status === "active" ? "success" : "neutral"}>{row.status}</Badge> },
    { key: "transfers", header: copy.transfers, render: (row) => (row.international_transfers ? copy.yes : copy.no) },
    { key: "review", header: copy.review, render: (row) => (row.review_due_at ? formatDateTime(row.review_due_at) : "—") },
  ];

  const dpiaColumns: Column<Dpia>[] = [
    { key: "title", header: copy.name, render: (row) => <strong>{row.title}</strong> },
    { key: "status", header: copy.status, render: (row) => <Badge tone={row.status === "approved" ? "success" : row.status === "rejected" ? "danger" : "warning"}>{row.status}</Badge> },
    { key: "risk", header: copy.risk, render: (row) => <Badge tone={row.residual_risk === "high" || row.residual_risk === "critical" ? "danger" : "neutral"}>{row.residual_risk}</Badge> },
    { key: "expired", header: copy.expires, render: (row) => <span className={row.expired ? "text-danger" : ""}>{row.expires_at ? formatDateTime(row.expires_at) : "—"}</span> },
    { key: "reviewer", header: copy.review, render: (row) => row.approved_by ?? row.reviewed_by ?? "—" },
    {
      key: "actions",
      header: "",
      align: "right",
      render: (row) => (
        <div style={{ display: "flex", gap: 4, justifyContent: "flex-end" }}>
          <Button size="sm" variant="ghost" disabled={row.status !== "draft"} onClick={() => decideDpia.mutate({ row, decision: "in_review" })}>{copy.submit}</Button>
          <Button size="sm" variant="primary" icon={CheckCircle2} disabled={row.status !== "in_review"} onClick={() => decideDpia.mutate({ row, decision: "approved" })}>{copy.approve}</Button>
        </div>
      ),
    },
  ];

  const evidenceColumns: Column<EvidenceLink>[] = [
    { key: "control", header: "Control", render: (row) => <span className="mono">{row.control_code || row.link_id.slice(0, 8)}</span> },
    { key: "title", header: copy.name, render: (row) => row.evidence_title ?? "—" },
    { key: "status", header: copy.status, render: (row) => <Badge tone={row.status === "valid" ? "success" : row.status === "expired" ? "danger" : "warning"}>{row.status}</Badge> },
    { key: "expires", header: copy.expires, render: (row) => (row.expires_at ? formatDateTime(row.expires_at) : "—") },
    { key: "actions", header: "", align: "right", render: (row) => <Button size="sm" icon={ShieldCheck} loading={verifyEvidence.isPending} onClick={() => verifyEvidence.mutate(row)}>{copy.verify}</Button> },
  ];

  return (
    <div>
      <PageHeader
        eyebrow={copy.eyebrow}
        title={copy.title}
        subtitle={copy.subtitle}
        actions={
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Button icon={RefreshCw} onClick={() => { summary.refetch(); nis2.refetch(); ropa.refetch(); dpia.refetch(); evidence.refetch(); }}>{copy.refresh}</Button>
            <Button variant="primary" icon={Plus} onClick={() => setTrackerOpen(true)}>{copy.createTracker}</Button>
          </div>
        }
      />

      <div className="grid kpi-grid" style={{ marginBottom: 16 }}>
        <Kpi label={copy.nis2} value={data.nis2_total} icon={CalendarClock} />
        <Kpi label={copy.overdue} value={data.nis2_overdue} tone={data.nis2_overdue ? "danger" : "success"} icon={CalendarClock} />
        <Kpi label={copy.active} value={`${data.ropa_active}/${data.ropa_total}`} icon={Gavel} />
        <Kpi label={copy.approved} value={`${data.dpia_approved}/${data.dpia_total}`} tone="success" icon={CheckCircle2} />
        <Kpi label={copy.expiredEvidence} value={data.evidence_expired} tone={data.evidence_expired ? "danger" : "success"} icon={ShieldCheck} />
        <Kpi label={copy.expiring} value={data.evidence_expiring_soon} tone={data.evidence_expiring_soon ? "warning" : "success"} icon={ShieldCheck} />
      </div>

      <Tabs
        items={[{ key: "nis2", label: copy.nis2, count: nis2Summary.data?.total ?? data.nis2_total }, { key: "ropa", label: copy.ropa, count: data.ropa_total }, { key: "dpia", label: copy.dpia, count: data.dpia_total }, { key: "evidence", label: copy.evidence, count: (evidence.data ?? []).length }]}
        value={tab}
        onChange={setTab}
        ariaLabel={copy.title}
      />

      {tab === "nis2" ? (
        <Card title={copy.nis2} actions={<Badge tone={nis2Summary.data?.late ? "danger" : "success"}>{copy.late}: {nis2Summary.data?.late ?? 0}</Badge>}>
          <DataTable columns={nis2Columns} rows={nis2.data?.items} rowKey={(row) => row.id} loading={nis2.isLoading} error={nis2.error ? <ErrorBanner message={errorMessage(nis2.error)} onRetry={() => nis2.refetch()} /> : undefined} empty={<EmptyState title={copy.emptyNis2} description={copy.emptyNis2Desc} />} />
        </Card>
      ) : null}

      {tab === "ropa" ? (
        <Card title={copy.ropa}>
          <DataTable columns={ropaColumns} rows={ropa.data?.items} rowKey={(row) => row.id} loading={ropa.isLoading} error={ropa.error ? <ErrorBanner message={errorMessage(ropa.error)} onRetry={() => ropa.refetch()} /> : undefined} empty={<EmptyState title={copy.emptyRopa} description={copy.emptyRopaDesc} />} />
        </Card>
      ) : null}

      {tab === "dpia" ? (
        <Card title={copy.dpia}>
          <DataTable columns={dpiaColumns} rows={dpia.data?.items} rowKey={(row) => row.id} loading={dpia.isLoading} error={dpia.error ? <ErrorBanner message={errorMessage(dpia.error)} onRetry={() => dpia.refetch()} /> : undefined} empty={<EmptyState title={copy.emptyDpia} description={copy.emptyDpiaDesc} />} />
        </Card>
      ) : null}

      {tab === "evidence" ? (
        <Card title={copy.evidence}>
          <DataTable columns={evidenceColumns} rows={evidence.data} rowKey={(row) => row.link_id} loading={evidence.isLoading} error={evidence.error ? <ErrorBanner message={errorMessage(evidence.error)} onRetry={() => evidence.refetch()} /> : undefined} empty={<EmptyState title={copy.emptyEvidence} description={copy.emptyEvidenceDesc} />} />
        </Card>
      ) : null}

      <Modal open={trackerOpen} onClose={() => setTrackerOpen(false)} title={copy.createTracker} footer={
        <>
          <Button variant="ghost" onClick={() => setTrackerOpen(false)}>Cancel</Button>
          <Button variant="primary" icon={Plus} loading={createTracker.isPending} disabled={!draft.incident_id} onClick={() => createTracker.mutate()}>{copy.createTracker}</Button>
        </>
      }>
        <Field label={copy.incident}>
          <Select value={draft.incident_id} onChange={(event) => setDraft({ ...draft, incident_id: event.target.value })}>
            <option value="">{copy.selectIncident}</option>
            {(incidents.data?.items ?? []).map((incident) => <option key={incident.id} value={incident.id}>{incident.ref} · {incident.title}</option>)}
          </Select>
        </Field>
        <Field label={copy.authority}><Input value={draft.authority} onChange={(event) => setDraft({ ...draft, authority: event.target.value })} /></Field>
        <Field label={copy.reference}><Input value={draft.reference} onChange={(event) => setDraft({ ...draft, reference: event.target.value })} /></Field>
      </Modal>
    </div>
  );
}
