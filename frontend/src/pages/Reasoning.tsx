import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookOpenCheck, CheckCircle2, CircleSlash, Link2, Plus, RefreshCw, Scale, TriangleAlert } from "lucide-react";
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
  Textarea,
  useToast,
  type Column,
} from "../components/ui";

interface Summary {
  claims_total: number;
  claims_accepted: number;
  claims_draft: number;
  claims_needs_review: number;
  facts_without_evidence: number;
  evidence_total: number;
  contradictions: number;
  invalid_citations: number;
  by_claim_type: Record<string, number>;
}

interface Claim {
  id: string;
  subject_key: string;
  statement: string;
  claim_type: string;
  polarity: string;
  confidence: number;
  status: string;
  created_by: string | null;
  reviewed_by: string | null;
  created_at: string;
}

interface Evidence {
  id: string;
  kind: string;
  title: string;
  source_ref: string;
  content_hash: string | null;
  observed_at: string;
  untrusted: boolean;
}

interface Grounding {
  verdict: "supported" | "contradicted" | "unsupported" | "unknown";
  support_count: number;
  refute_count: number;
  context_count: number;
  valid_citations: number;
  invalid_citations: number;
  source_diversity: number;
  grounded: boolean;
  reasons: string[];
}

interface LinkRow {
  id: string;
  evidence_id: string;
  relation: string;
  strength: number;
  citation_valid: boolean;
  evidence: Evidence | null;
}

interface ClaimDetail extends Claim {
  links: LinkRow[];
  grounding: Grounding;
}

interface Contradiction {
  subject_key: string;
  assert_claim_id: string;
  deny_claim_id: string;
  assert_statement: string;
  deny_statement: string;
  assert_status: string;
  deny_status: string;
}

type Tab = "claims" | "evidence" | "contradictions";

const CLAIM_TYPES = ["fact", "observed", "inference", "hypothesis", "unknown", "contradiction"];
const EVIDENCE_KINDS = ["event", "alert", "asset", "vulnerability", "indicator", "incident", "document", "external", "forensic"];

const COPY = {
  es: {
    eyebrow: "IA · Evidencia",
    title: "Razonamiento y evidencia",
    subtitle: "Hechos, observaciones, inferencias e hipótesis trazables a evidencia con validación de citas y revisión independiente.",
    refresh: "Actualizar",
    claims: "Claims",
    evidence: "Evidencia",
    contradictions: "Contradicciones",
    accepted: "Aceptadas",
    draft: "Borradores",
    needsReview: "Requieren revisión",
    factsWithout: "Hechos sin evidencia",
    invalidCitations: "Citas inválidas",
    newClaim: "Nuevo claim",
    newEvidence: "Nueva evidencia",
    subject: "Sujeto",
    statement: "Afirmación",
    claimType: "Tipo",
    polarity: "Polaridad",
    confidence: "Confianza",
    created: "Creado",
    status: "Estado",
    emptyClaims: "Sin claims",
    emptyClaimsDesc: "Registra una afirmación y vincúlala a evidencia verificable.",
    emptyEvidence: "Sin evidencia",
    emptyEvidenceDesc: "Registra eventos, documentos o advisories con procedencia e integridad.",
    emptyContradictions: "Sin contradicciones",
    emptyContradictionsDesc: "No hay claims opuestos activos sobre el mismo sujeto.",
    detail: "Detalle del claim",
    grounding: "Grounding",
    reasons: "Razones",
    links: "Evidencia vinculada",
    addLink: "Vincular evidencia",
    relation: "Relación",
    strength: "Fuerza",
    review: "Revisión independiente",
    reviewNote: "Nota de revisión",
    accept: "Aceptar",
    reject: "Rechazar",
    needsReviewAction: "Marcar para revisión",
    claimCreated: "Claim creado",
    evidenceCreated: "Evidencia registrada",
    linked: "Evidencia vinculada",
    reviewed: "Decisión registrada",
    error: "La operación falló",
    kind: "Tipo",
    evidenceTitle: "Título",
    sourceRef: "Referencia de origen",
    sourceRefHint: "Evento, incidente o URL HTTPS para fuentes externas.",
    contentHash: "SHA-256 (documento/externo)",
    observedAt: "Observado en",
    untrusted: "Dato no confiable",
    selectEvidence: "Selecciona evidencia",
    noLinks: "Sin evidencia vinculada",
    citationValid: "Cita válida",
    citationInvalid: "Cita inválida",
    verdict: "Veredicto",
    acceptedBy: "Revisado por",
    no: "No",
    yes: "Sí",
  },
  en: {
    eyebrow: "AI · Evidence",
    title: "Evidence reasoning",
    subtitle: "Facts, observations, inferences and hypotheses traceable to evidence, with citation grading and independent review.",
    refresh: "Refresh",
    claims: "Claims",
    evidence: "Evidence",
    contradictions: "Contradictions",
    accepted: "Accepted",
    draft: "Drafts",
    needsReview: "Needs review",
    factsWithout: "Facts without evidence",
    invalidCitations: "Invalid citations",
    newClaim: "New claim",
    newEvidence: "New evidence",
    subject: "Subject",
    statement: "Statement",
    claimType: "Type",
    polarity: "Polarity",
    confidence: "Confidence",
    created: "Created",
    status: "Status",
    emptyClaims: "No claims",
    emptyClaimsDesc: "Record a claim and link it to verifiable evidence.",
    emptyEvidence: "No evidence",
    emptyEvidenceDesc: "Record events, documents or advisories with provenance and integrity.",
    emptyContradictions: "No contradictions",
    emptyContradictionsDesc: "No opposing active claims on the same subject.",
    detail: "Claim detail",
    grounding: "Grounding",
    reasons: "Reasons",
    links: "Linked evidence",
    addLink: "Link evidence",
    relation: "Relation",
    strength: "Strength",
    review: "Independent review",
    reviewNote: "Review note",
    accept: "Accept",
    reject: "Reject",
    needsReviewAction: "Flag for review",
    claimCreated: "Claim created",
    evidenceCreated: "Evidence recorded",
    linked: "Evidence linked",
    reviewed: "Decision recorded",
    error: "Operation failed",
    kind: "Kind",
    evidenceTitle: "Title",
    sourceRef: "Source reference",
    sourceRefHint: "Event, incident or HTTPS URL for external sources.",
    contentHash: "SHA-256 (document/external)",
    observedAt: "Observed at",
    untrusted: "Untrusted data",
    selectEvidence: "Select evidence",
    noLinks: "No linked evidence",
    citationValid: "Valid citation",
    citationInvalid: "Invalid citation",
    verdict: "Verdict",
    acceptedBy: "Reviewed by",
    no: "No",
    yes: "Yes",
  },
};

export function ReasoningPage() {
  const { lang } = useI18n();
  const copy = COPY[lang];
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<Tab>("claims");
  const [claimOpen, setClaimOpen] = useState(false);
  const [evidenceOpen, setEvidenceOpen] = useState(false);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [linkOpen, setLinkOpen] = useState(false);
  const [evidenceId, setEvidenceId] = useState("");
  const [relation, setRelation] = useState("supports");
  const [reviewNote, setReviewNote] = useState("");
  const [claimDraft, setClaimDraft] = useState({ subject_key: "", statement: "", claim_type: "fact", confidence: "0.7" });
  const [evidenceDraft, setEvidenceDraft] = useState({ kind: "event", title: "", source_ref: "", content_hash: "", observed_at: "" });

  const summary = useQuery({ queryKey: ["reasoning", "summary"], queryFn: () => api.get<Summary>("/reasoning/summary") });
  const claims = useQuery({ queryKey: ["reasoning", "claims"], queryFn: () => api.get<Page<Claim>>("/reasoning/claims", { page_size: 100 }) });
  const evidence = useQuery({ queryKey: ["reasoning", "evidence"], queryFn: () => api.get<Page<Evidence>>("/reasoning/evidence", { page_size: 100 }) });
  const contradictions = useQuery({ queryKey: ["reasoning", "contradictions"], queryFn: () => api.get<Contradiction[]>("/reasoning/contradictions") });
  const detail = useQuery({
    queryKey: ["reasoning", "claim", detailId],
    queryFn: () => api.get<ClaimDetail>(`/reasoning/claims/${detailId}`),
    enabled: Boolean(detailId),
  });

  const createClaim = useMutation({
    mutationFn: () => api.post<Claim>("/reasoning/claims", {
      subject_key: claimDraft.subject_key.trim(),
      statement: claimDraft.statement.trim(),
      claim_type: claimDraft.claim_type,
      confidence: Number(claimDraft.confidence),
    }),
    onSuccess: () => { toast.push(copy.claimCreated, "success"); setClaimOpen(false); queryClient.invalidateQueries({ queryKey: ["reasoning"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const createEvidence = useMutation({
    mutationFn: () => api.post<Evidence>("/reasoning/evidence", {
      kind: evidenceDraft.kind,
      title: evidenceDraft.title.trim(),
      source_ref: evidenceDraft.source_ref.trim(),
      content_hash: evidenceDraft.content_hash.trim() || null,
      observed_at: evidenceDraft.observed_at ? new Date(evidenceDraft.observed_at).toISOString() : null,
      untrusted: evidenceDraft.kind === "external" || evidenceDraft.kind === "document",
    }),
    onSuccess: () => { toast.push(copy.evidenceCreated, "success"); setEvidenceOpen(false); queryClient.invalidateQueries({ queryKey: ["reasoning"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const link = useMutation({
    mutationFn: () => api.post(`/reasoning/claims/${detailId}/evidence`, { evidence_id: evidenceId, relation, strength: 0.7 }),
    onSuccess: () => { toast.push(copy.linked, "success"); setLinkOpen(false); queryClient.invalidateQueries({ queryKey: ["reasoning"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const review = useMutation({
    mutationFn: (decision: string) => api.post(`/reasoning/claims/${detailId}/review`, { decision, note: reviewNote.trim() || null }),
    onSuccess: () => { toast.push(copy.reviewed, "success"); setReviewNote(""); queryClient.invalidateQueries({ queryKey: ["reasoning"] }); },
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
  const data = summary.data as Summary;

  const claimColumns: Column<Claim>[] = [
    { key: "statement", header: copy.statement, render: (row) => <div><strong>{row.statement}</strong><div className="mono muted" style={{ fontSize: 10.5 }}>{row.subject_key}</div></div> },
    { key: "type", header: copy.claimType, render: (row) => <Badge tone={row.claim_type === "fact" ? "success" : row.claim_type === "contradiction" ? "danger" : "neutral"}>{row.claim_type}</Badge> },
    { key: "confidence", header: copy.confidence, render: (row) => `${Math.round(row.confidence * 100)}%` },
    { key: "status", header: copy.status, render: (row) => <Badge tone={row.status === "accepted" ? "success" : row.status === "rejected" ? "danger" : row.status === "needs_review" ? "warning" : "neutral"}>{row.status}</Badge> },
    { key: "created", header: copy.created, render: (row) => formatDateTime(row.created_at) },
  ];

  const evidenceColumns: Column<Evidence>[] = [
    { key: "title", header: copy.evidenceTitle, render: (row) => <div><strong>{row.title}</strong><div className="mono muted" style={{ fontSize: 10.5 }}>{row.source_ref}</div></div> },
    { key: "kind", header: copy.kind, render: (row) => <Badge>{row.kind}</Badge> },
    { key: "hash", header: "SHA-256", render: (row) => <span className="mono" style={{ fontSize: 10.5 }}>{row.content_hash ? `${row.content_hash.slice(0, 12)}…` : "—"}</span> },
    { key: "observed", header: copy.observedAt, render: (row) => formatDateTime(row.observed_at) },
    { key: "trust", header: copy.untrusted, render: (row) => <Badge tone={row.untrusted ? "warning" : "success"}>{row.untrusted ? copy.yes : copy.no}</Badge> },
  ];

  return (
    <div>
      <PageHeader
        eyebrow={copy.eyebrow}
        title={copy.title}
        subtitle={copy.subtitle}
        actions={
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Button icon={RefreshCw} onClick={() => { summary.refetch(); claims.refetch(); evidence.refetch(); contradictions.refetch(); }}>{copy.refresh}</Button>
            <Button icon={BookOpenCheck} onClick={() => setEvidenceOpen(true)}>{copy.newEvidence}</Button>
            <Button variant="primary" icon={Plus} onClick={() => setClaimOpen(true)}>{copy.newClaim}</Button>
          </div>
        }
      />

      <div className="grid kpi-grid" style={{ marginBottom: 16 }}>
        <Kpi label={copy.claims} value={data.claims_total} icon={BookOpenCheck} />
        <Kpi label={copy.accepted} value={data.claims_accepted} tone="success" icon={CheckCircle2} />
        <Kpi label={copy.needsReview} value={data.claims_needs_review} tone={data.claims_needs_review ? "warning" : "success"} icon={Scale} />
        <Kpi label={copy.factsWithout} value={data.facts_without_evidence} tone={data.facts_without_evidence ? "danger" : "success"} icon={CircleSlash} />
        <Kpi label={copy.invalidCitations} value={data.invalid_citations} tone={data.invalid_citations ? "danger" : "success"} icon={TriangleAlert} />
      </div>

      <Tabs
        items={[{ key: "claims", label: copy.claims, count: data.claims_total }, { key: "evidence", label: copy.evidence, count: data.evidence_total }, { key: "contradictions", label: copy.contradictions, count: data.contradictions }]}
        value={tab}
        onChange={setTab}
        ariaLabel={copy.title}
      />

      {tab === "claims" ? (
        <Card title={copy.claims}>
          <DataTable
            columns={claimColumns}
            rows={claims.data?.items}
            rowKey={(row) => row.id}
            loading={claims.isLoading}
            onRowClick={(row) => { setDetailId(row.id); setReviewNote(""); }}
            error={claims.error ? <ErrorBanner message={errorMessage(claims.error)} onRetry={() => claims.refetch()} /> : undefined}
            empty={<EmptyState title={copy.emptyClaims} description={copy.emptyClaimsDesc} />}
          />
        </Card>
      ) : null}

      {tab === "evidence" ? (
        <Card title={copy.evidence}>
          <DataTable columns={evidenceColumns} rows={evidence.data?.items} rowKey={(row) => row.id} loading={evidence.isLoading} error={evidence.error ? <ErrorBanner message={errorMessage(evidence.error)} onRetry={() => evidence.refetch()} /> : undefined} empty={<EmptyState title={copy.emptyEvidence} description={copy.emptyEvidenceDesc} />} />
        </Card>
      ) : null}

      {tab === "contradictions" ? (
        <Card title={copy.contradictions} actions={<Badge tone={contradictions.data?.length ? "danger" : "success"}>{contradictions.data?.length ?? 0}</Badge>}>
          {contradictions.error ? <ErrorBanner message={errorMessage(contradictions.error)} onRetry={() => contradictions.refetch()} /> : null}
          {contradictions.data?.length ? (
            <div style={{ display: "grid", gap: 8 }}>
              {contradictions.data.map((item) => (
                <div key={`${item.assert_claim_id}-${item.deny_claim_id}`} className="card card-pad" style={{ padding: 12 }}>
                  <div className="mono muted" style={{ fontSize: 10.5, marginBottom: 4 }}>{item.subject_key}</div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", fontSize: 12 }}>
                    <Badge tone="warning">ASSERT: {item.assert_statement}</Badge>
                    <Badge tone="danger">DENY: {item.deny_statement}</Badge>
                  </div>
                </div>
              ))}
            </div>
          ) : <EmptyState title={copy.emptyContradictions} description={copy.emptyContradictionsDesc} />}
        </Card>
      ) : null}

      <Modal open={claimOpen} onClose={() => setClaimOpen(false)} title={copy.newClaim} size="lg" footer={
        <>
          <Button variant="ghost" onClick={() => setClaimOpen(false)}>Cancel</Button>
          <Button variant="primary" icon={Plus} loading={createClaim.isPending} disabled={!claimDraft.subject_key || claimDraft.statement.length < 3} onClick={() => createClaim.mutate()}>{copy.newClaim}</Button>
        </>
      }>
        <Field label={copy.subject}><Input value={claimDraft.subject_key} onChange={(event) => setClaimDraft({ ...claimDraft, subject_key: event.target.value })} placeholder="host:dc-01" /></Field>
        <Field label={copy.statement}><Textarea rows={3} value={claimDraft.statement} onChange={(event) => setClaimDraft({ ...claimDraft, statement: event.target.value })} /></Field>
        <div className="grid" style={{ gridTemplateColumns: "1fr 1fr" }}>
          <Field label={copy.claimType}>
            <Select value={claimDraft.claim_type} onChange={(event) => setClaimDraft({ ...claimDraft, claim_type: event.target.value })}>
              {CLAIM_TYPES.map((type) => <option key={type} value={type}>{type}</option>)}
            </Select>
          </Field>
          <Field label={copy.confidence}><Input type="number" min={0} max={1} step={0.05} value={claimDraft.confidence} onChange={(event) => setClaimDraft({ ...claimDraft, confidence: event.target.value })} /></Field>
        </div>
      </Modal>

      <Modal open={evidenceOpen} onClose={() => setEvidenceOpen(false)} title={copy.newEvidence} size="lg" footer={
        <>
          <Button variant="ghost" onClick={() => setEvidenceOpen(false)}>Cancel</Button>
          <Button variant="primary" icon={Plus} loading={createEvidence.isPending} disabled={!evidenceDraft.title || !evidenceDraft.source_ref} onClick={() => createEvidence.mutate()}>{copy.newEvidence}</Button>
        </>
      }>
        <div className="grid" style={{ gridTemplateColumns: "1fr 2fr" }}>
          <Field label={copy.kind}>
            <Select value={evidenceDraft.kind} onChange={(event) => setEvidenceDraft({ ...evidenceDraft, kind: event.target.value })}>
              {EVIDENCE_KINDS.map((kind) => <option key={kind} value={kind}>{kind}</option>)}
            </Select>
          </Field>
          <Field label={copy.evidenceTitle}><Input value={evidenceDraft.title} onChange={(event) => setEvidenceDraft({ ...evidenceDraft, title: event.target.value })} /></Field>
        </div>
        <Field label={copy.sourceRef} hint={copy.sourceRefHint}><Input value={evidenceDraft.source_ref} onChange={(event) => setEvidenceDraft({ ...evidenceDraft, source_ref: event.target.value })} placeholder="event:12345 o https://vendor.example.eu/advisory" /></Field>
        <Field label={copy.contentHash}><Input value={evidenceDraft.content_hash} onChange={(event) => setEvidenceDraft({ ...evidenceDraft, content_hash: event.target.value })} placeholder="64 hex characters" /></Field>
        <Field label={copy.observedAt}><Input type="datetime-local" value={evidenceDraft.observed_at} onChange={(event) => setEvidenceDraft({ ...evidenceDraft, observed_at: event.target.value })} /></Field>
      </Modal>

      <Modal open={Boolean(detailId)} onClose={() => setDetailId(null)} title={copy.detail} size="lg">
        {detail.isLoading ? <PageSkeleton /> : detail.error ? <ErrorBanner message={errorMessage(detail.error)} onRetry={() => detail.refetch()} /> : detail.data ? (
          <div>
            <h3 style={{ fontSize: 15, marginBottom: 4 }}>{detail.data.statement}</h3>
            <div className="mono muted" style={{ fontSize: 11, marginBottom: 12 }}>{detail.data.subject_key}</div>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 12 }}>
              <Badge>{detail.data.claim_type}</Badge>
              <Badge tone={detail.data.status === "accepted" ? "success" : detail.data.status === "rejected" ? "danger" : "warning"}>{detail.data.status}</Badge>
              <Badge tone={detail.data.grounding.grounded ? "success" : "warning"}>{copy.verdict}: {detail.data.grounding.verdict}</Badge>
              <Badge tone="neutral">{copy.confidence}: {Math.round(detail.data.confidence * 100)}%</Badge>
            </div>
            <div className="grid" style={{ gridTemplateColumns: "repeat(4, minmax(70px, 1fr))", gap: 8, marginBottom: 12 }}>
              <div className="card card-pad" style={{ padding: 10 }}><div className="muted" style={{ fontSize: 10 }}>supports</div><div className="mono">{detail.data.grounding.support_count}</div></div>
              <div className="card card-pad" style={{ padding: 10 }}><div className="muted" style={{ fontSize: 10 }}>refutes</div><div className="mono">{detail.data.grounding.refute_count}</div></div>
              <div className="card card-pad" style={{ padding: 10 }}><div className="muted" style={{ fontSize: 10 }}>valid citations</div><div className="mono">{detail.data.grounding.valid_citations}</div></div>
              <div className="card card-pad" style={{ padding: 10 }}><div className="muted" style={{ fontSize: 10 }}>sources</div><div className="mono">{detail.data.grounding.source_diversity}</div></div>
            </div>
            {detail.data.grounding.reasons.length ? (
              <ul className="list-reset" style={{ display: "grid", gap: 4, marginBottom: 12 }}>
                {detail.data.grounding.reasons.map((reason) => <li key={reason} className="muted" style={{ fontSize: 11.5 }}>• {reason}</li>)}
              </ul>
            ) : null}
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", margin: "12px 0 8px" }}>
              <h3 style={{ fontSize: 13 }}>{copy.links}</h3>
              <Button size="sm" icon={Link2} disabled={!evidence.data?.items.length || ["accepted", "rejected"].includes(detail.data.status)} onClick={() => { setLinkOpen(true); setEvidenceId(evidence.data?.items[0]?.id ?? ""); }}>{copy.addLink}</Button>
            </div>
            {detail.data.links.length ? (
              <div className="table-wrap">
                <table className="data">
                  <thead><tr><th>{copy.evidence}</th><th>{copy.relation}</th><th>{copy.citationValid}</th></tr></thead>
                  <tbody>
                    {detail.data.links.map((row) => (
                      <tr key={row.id}>
                        <td><div>{row.evidence?.title ?? row.evidence_id}</div><div className="mono muted" style={{ fontSize: 10.5 }}>{row.evidence?.source_ref}</div></td>
                        <td><Badge tone={row.relation === "supports" ? "success" : row.relation === "refutes" ? "danger" : "neutral"}>{row.relation}</Badge></td>
                        <td><Badge tone={row.citation_valid ? "success" : "danger"}>{row.citation_valid ? copy.citationValid : copy.citationInvalid}</Badge></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <EmptyState title={copy.noLinks} />}
            <h3 style={{ fontSize: 13, margin: "16px 0 8px" }}>{copy.review}</h3>
            <Field label={copy.reviewNote}><Input value={reviewNote} onChange={(event) => setReviewNote(event.target.value)} maxLength={2000} /></Field>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <Button size="sm" variant="primary" icon={CheckCircle2} loading={review.isPending} onClick={() => review.mutate("accepted")}>{copy.accept}</Button>
              <Button size="sm" variant="danger" icon={CircleSlash} loading={review.isPending} disabled={!reviewNote.trim()} onClick={() => review.mutate("rejected")}>{copy.reject}</Button>
              <Button size="sm" loading={review.isPending} disabled={!reviewNote.trim()} onClick={() => review.mutate("needs_review")}>{copy.needsReviewAction}</Button>
            </div>
          </div>
        ) : null}
      </Modal>

      <Modal open={linkOpen} onClose={() => setLinkOpen(false)} title={copy.addLink} footer={
        <>
          <Button variant="ghost" onClick={() => setLinkOpen(false)}>Cancel</Button>
          <Button variant="primary" icon={Link2} loading={link.isPending} disabled={!evidenceId} onClick={() => link.mutate()}>{copy.addLink}</Button>
        </>
      }>
        <Field label={copy.selectEvidence}>
          <Select value={evidenceId} onChange={(event) => setEvidenceId(event.target.value)}>
            {(evidence.data?.items ?? []).map((item) => <option key={item.id} value={item.id}>{item.kind} · {item.title}</option>)}
          </Select>
        </Field>
        <Field label={copy.relation}>
          <Select value={relation} onChange={(event) => setRelation(event.target.value)}>
            <option value="supports">supports</option>
            <option value="refutes">refutes</option>
            <option value="context">context</option>
          </Select>
        </Field>
      </Modal>
    </div>
  );
}
