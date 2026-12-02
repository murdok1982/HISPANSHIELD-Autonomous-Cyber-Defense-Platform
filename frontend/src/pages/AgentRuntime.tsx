import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Ban, ListChecks, Play, Plus, RefreshCw, RotateCcw, ShieldCheck } from "lucide-react";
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
  Kpi,
  Modal,
  PageHeader,
  PageSkeleton,
  Select,
  Textarea,
  useToast,
  type Column,
} from "../components/ui";

interface Agent {
  id: string;
  code: string;
  name: string;
  max_autonomy: string;
  enabled: boolean;
}

interface Handler {
  name: string;
  kind: string;
  read_only: boolean;
  description: string;
}

interface Summary {
  total: number;
  by_status: Record<string, number>;
  pending_steps: number;
  dead_letters: number;
  lease_expired: number;
  avg_steps_per_execution: number;
}

interface Execution {
  id: string;
  agent_id: string;
  objective: string;
  status: string;
  autonomy_level: string;
  plan: { key: string; handler: string; kind: string }[];
  usage: Record<string, number>;
  checkpoint_step: number;
  attempts: number;
  max_attempts: number;
  error: string | null;
  created_at: string;
  finished_at: string | null;
}

interface Step {
  id: string;
  step_key: string;
  step_index: number;
  kind: string;
  handler: string;
  status: string;
  output: Record<string, unknown>;
  evidence: Record<string, unknown>[];
  attempts: number;
  error: string | null;
  finished_at: string | null;
}

interface EventRow {
  id: number;
  at: string;
  event_type: string;
  actor: string | null;
  payload: Record<string, unknown>;
}

interface ExecutionDetail extends Execution {
  steps: Step[];
  events: EventRow[];
}

const DEFAULT_PLAN = ["inventory_snapshot", "open_incidents", "threat_indicators", "graph_summary"];

const COPY = {
  es: {
    eyebrow: "IA · Ejecución durable",
    title: "Runtime de agentes",
    subtitle: "Investigaciones read-only con checkpoints, presupuestos, leases y recuperación tras reinicio. Sin capacidad de ejecución defensiva.",
    refresh: "Actualizar",
    total: "Ejecuciones",
    running: "En curso",
    pending: "Pasos pendientes",
    deadLetters: "Dead letters",
    avgSteps: "Pasos medios",
    executions: "Ejecuciones",
    create: "Nueva investigación",
    objective: "Objetivo",
    agent: "Agente",
    autonomy: "Autonomía",
    plan: "Plan read-only",
    planHint: "Solo handlers deterministas y de lectura. El runtime no puede invocar el broker.",
    run: "Ejecutar lote",
    resume: "Reanudar",
    cancel: "Cancelar",
    reconcile: "Reconciliar",
    detail: "Detalle de ejecución",
    steps: "Pasos",
    events: "Eventos",
    checkpoint: "Checkpoint",
    usage: "Uso",
    attempts: "Intentos",
    created: "Creada",
    empty: "Sin ejecuciones",
    emptyDesc: "Crea una investigación durable para verificar el runtime.",
    createdOk: "Investigación creada",
    runOk: "Lote ejecutado",
    cancelOk: "Ejecución cancelada",
    resumeOk: "Ejecución reanudada",
    reconcileOk: "Dead letter reconciliada",
    error: "La operación falló",
    status: "Estado",
    objectiveCol: "Objetivo",
    planCol: "Plan",
    progress: "Progreso",
    noSteps: "Sin pasos",
    errorLabel: "Error",
    stepOutput: "Salida",
    evidence: "Evidencia",
  },
  en: {
    eyebrow: "AI · Durable execution",
    title: "Agent runtime",
    subtitle: "Read-only investigations with checkpoints, budgets, leases and restart recovery. No defensive execution capability.",
    refresh: "Refresh",
    total: "Executions",
    running: "Running",
    pending: "Pending steps",
    deadLetters: "Dead letters",
    avgSteps: "Average steps",
    executions: "Executions",
    create: "New investigation",
    objective: "Objective",
    agent: "Agent",
    autonomy: "Autonomy",
    plan: "Read-only plan",
    planHint: "Deterministic read-only handlers only. The runtime cannot invoke the broker.",
    run: "Run batch",
    resume: "Resume",
    cancel: "Cancel",
    reconcile: "Reconcile",
    detail: "Execution detail",
    steps: "Steps",
    events: "Events",
    checkpoint: "Checkpoint",
    usage: "Usage",
    attempts: "Attempts",
    created: "Created",
    empty: "No executions",
    emptyDesc: "Create a durable investigation to exercise the runtime.",
    createdOk: "Investigation created",
    runOk: "Batch executed",
    cancelOk: "Execution cancelled",
    resumeOk: "Execution resumed",
    reconcileOk: "Dead letter reconciled",
    error: "Operation failed",
    status: "Status",
    objectiveCol: "Objective",
    planCol: "Plan",
    progress: "Progress",
    noSteps: "No steps",
    errorLabel: "Error",
    stepOutput: "Output",
    evidence: "Evidence",
  },
};

export function AgentRuntimePage() {
  const { lang } = useI18n();
  const copy = COPY[lang];
  const toast = useToast();
  const queryClient = useQueryClient();
  const [createOpen, setCreateOpen] = useState(false);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [draft, setDraft] = useState({ agent_id: "", objective: "", autonomy_level: "A1", handlers: DEFAULT_PLAN });

  const summary = useQuery({ queryKey: ["runtime", "summary"], queryFn: () => api.get<Summary>("/agent-runtime/summary") });
  const executions = useQuery({ queryKey: ["runtime", "executions"], queryFn: () => api.get<Page<Execution>>("/agent-runtime/executions", { page_size: 100 }) });
  const handlers = useQuery({ queryKey: ["runtime", "handlers"], queryFn: () => api.get<Handler[]>("/agent-runtime/handlers") });
  const agents = useQuery({ queryKey: ["runtime", "agents"], queryFn: () => api.get<Page<Agent>>("/agents", { page_size: 200, enabled: true }) });
  const detail = useQuery({
    queryKey: ["runtime", "execution", detailId],
    queryFn: () => api.get<ExecutionDetail>(`/agent-runtime/executions/${detailId}`),
    enabled: Boolean(detailId),
  });

  const create = useMutation({
    mutationFn: () =>
      api.post<Execution>("/agent-runtime/executions", {
        agent_id: draft.agent_id,
        objective: draft.objective.trim(),
        autonomy_level: draft.autonomy_level,
        plan: draft.handlers.map((handler, index) => ({ key: `${index + 1}-${handler}`, kind: "tool", handler, input: {} })),
      }),
    onSuccess: () => {
      toast.push(copy.createdOk, "success");
      setCreateOpen(false);
      setDraft({ agent_id: "", objective: "", autonomy_level: "A1", handlers: DEFAULT_PLAN });
      queryClient.invalidateQueries({ queryKey: ["runtime"] });
    },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const run = useMutation({
    mutationFn: (execution: Execution) => api.post(`/agent-runtime/executions/${execution.id}/run`, { max_steps: 20 }),
    onSuccess: () => {
      toast.push(copy.runOk, "success");
      queryClient.invalidateQueries({ queryKey: ["runtime"] });
    },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const cancel = useMutation({
    mutationFn: (execution: Execution) => api.post(`/agent-runtime/executions/${execution.id}/cancel`, {}),
    onSuccess: () => { toast.push(copy.cancelOk, "success"); queryClient.invalidateQueries({ queryKey: ["runtime"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const resume = useMutation({
    mutationFn: (execution: Execution) => api.post(`/agent-runtime/executions/${execution.id}/resume`, {}),
    onSuccess: () => { toast.push(copy.resumeOk, "success"); queryClient.invalidateQueries({ queryKey: ["runtime"] }); },
    onError: (error) => toast.push(`${copy.error}: ${errorMessage(error)}`, "error"),
  });

  const reconcile = useMutation({
    mutationFn: (execution: Execution) => api.post(`/agent-runtime/executions/${execution.id}/reconcile`, {}),
    onSuccess: () => { toast.push(copy.reconcileOk, "success"); queryClient.invalidateQueries({ queryKey: ["runtime"] }); },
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

  const columns: Column<Execution>[] = [
    { key: "objective", header: copy.objectiveCol, render: (row) => <div><strong>{row.objective}</strong><div className="muted mono" style={{ fontSize: 10.5 }}>{row.id.slice(0, 8)} · {row.autonomy_level}</div></div> },
    { key: "status", header: copy.status, render: (row) => <Badge tone={row.status === "completed" ? "success" : row.status === "dead_letter" || row.status === "failed" ? "danger" : row.status === "cancelled" ? "neutral" : "warning"}>{row.status}</Badge> },
    { key: "plan", header: copy.planCol, render: (row) => <Badge>{row.plan.length} handlers</Badge> },
    { key: "progress", header: copy.progress, render: (row) => <span className="mono" style={{ fontSize: 11 }}>{row.usage.steps ?? 0}/{row.plan.length}</span> },
    { key: "attempts", header: copy.attempts, render: (row) => `${row.attempts}/${row.max_attempts}` },
    { key: "created", header: copy.created, render: (row) => formatDateTime(row.created_at) },
    {
      key: "actions",
      header: "",
      align: "right",
      render: (row) => (
        <div style={{ display: "flex", gap: 4, justifyContent: "flex-end", flexWrap: "wrap" }}>
          <Button size="sm" variant="ghost" onClick={() => setDetailId(row.id)}><ListChecks size={13} /></Button>
          <Button size="sm" variant="primary" icon={Play} disabled={row.status !== "queued"} loading={run.isPending} onClick={() => run.mutate(row)}>{copy.run}</Button>
          <Button size="sm" icon={RotateCcw} disabled={!["paused", "dead_letter", "queued"].includes(row.status)} onClick={() => resume.mutate(row)}>{copy.resume}</Button>
          <Button size="sm" variant="danger" icon={Ban} disabled={["completed", "cancelled"].includes(row.status)} onClick={() => cancel.mutate(row)}>{copy.cancel}</Button>
          {row.status === "dead_letter" ? <Button size="sm" variant="ghost" icon={ShieldCheck} onClick={() => reconcile.mutate(row)}>{copy.reconcile}</Button> : null}
        </div>
      ),
    },
  ];

  return (
    <div>
      <PageHeader
        eyebrow={copy.eyebrow}
        title={copy.title}
        subtitle={copy.subtitle}
        actions={
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Button icon={RefreshCw} onClick={() => { summary.refetch(); executions.refetch(); }}>{copy.refresh}</Button>
            <Button variant="primary" icon={Plus} onClick={() => setCreateOpen(true)}>{copy.create}</Button>
          </div>
        }
      />

      <div className="grid kpi-grid" style={{ marginBottom: 16 }}>
        <Kpi label={copy.total} value={data.total} icon={Activity} />
        <Kpi label={copy.running} value={data.by_status.running ?? 0} tone="warning" icon={Play} />
        <Kpi label={copy.pending} value={data.pending_steps} tone={data.pending_steps ? "warning" : "success"} icon={ListChecks} />
        <Kpi label={copy.deadLetters} value={data.dead_letters} tone={data.dead_letters ? "danger" : "success"} icon={Ban} />
        <Kpi label={copy.avgSteps} value={data.avg_steps_per_execution} icon={ShieldCheck} />
      </div>

      <Card title={copy.executions} actions={<Badge>{executions.data?.meta.total ?? 0}</Badge>}>
        <DataTable
          columns={columns}
          rows={executions.data?.items}
          rowKey={(row) => row.id}
          loading={executions.isLoading}
          error={executions.error ? <ErrorBanner message={errorMessage(executions.error)} onRetry={() => executions.refetch()} /> : undefined}
          empty={<EmptyState title={copy.empty} description={copy.emptyDesc} action={<Button variant="primary" icon={Plus} onClick={() => setCreateOpen(true)}>{copy.create}</Button>} />}
        />
      </Card>

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title={copy.create} size="lg" footer={
        <>
          <Button variant="ghost" onClick={() => setCreateOpen(false)}>Cancel</Button>
          <Button variant="primary" icon={Plus} loading={create.isPending} disabled={!draft.agent_id || draft.objective.trim().length < 3 || !draft.handlers.length} onClick={() => create.mutate()}>{copy.create}</Button>
        </>
      }>
        <div className="grid" style={{ gridTemplateColumns: "1fr 1fr" }}>
          <Field label={copy.agent}>
            <Select value={draft.agent_id} onChange={(event) => setDraft({ ...draft, agent_id: event.target.value })}>
              <option value="">—</option>
              {(agents.data?.items ?? []).filter((agent) => agent.enabled).map((agent) => <option key={agent.id} value={agent.id}>{agent.name} · max {agent.max_autonomy}</option>)}
            </Select>
          </Field>
          <Field label={copy.autonomy}>
            <Select value={draft.autonomy_level} onChange={(event) => setDraft({ ...draft, autonomy_level: event.target.value })}>
              <option value="A0">A0</option>
              <option value="A1">A1</option>
            </Select>
          </Field>
        </div>
        <Field label={copy.objective}>
          <Textarea rows={3} value={draft.objective} onChange={(event) => setDraft({ ...draft, objective: event.target.value })} placeholder="Triage inicial de exposición y amenazas activas…" />
        </Field>
        <Field label={copy.plan} hint={copy.planHint}>
          <div style={{ display: "grid", gap: 6 }}>
            {(handlers.data ?? []).map((handler) => (
              <label key={handler.name} style={{ display: "flex", gap: 8, alignItems: "flex-start", fontSize: 12.5 }}>
                <input
                  type="checkbox"
                  checked={draft.handlers.includes(handler.name)}
                  onChange={(event) => setDraft({
                    ...draft,
                    handlers: event.target.checked
                      ? [...draft.handlers, handler.name]
                      : draft.handlers.filter((item) => item !== handler.name),
                  })}
                  style={{ marginTop: 3 }}
                />
                <span><strong className="mono" style={{ fontSize: 11.5 }}>{handler.name}</strong><br /><span className="muted">{handler.description}</span></span>
              </label>
            ))}
          </div>
        </Field>
      </Modal>

      <Modal open={Boolean(detailId)} onClose={() => setDetailId(null)} title={copy.detail} size="lg">
        {detail.isLoading ? <PageSkeleton /> : detail.error ? <ErrorBanner message={errorMessage(detail.error)} onRetry={() => detail.refetch()} /> : detail.data ? (
          <div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
              <Badge tone={detail.data.status === "completed" ? "success" : detail.data.status === "dead_letter" ? "danger" : "warning"}>{detail.data.status}</Badge>
              <Badge>{detail.data.autonomy_level}</Badge>
              <Badge tone="neutral">{copy.checkpoint}: {detail.data.checkpoint_step + 1}/{detail.data.plan.length}</Badge>
              <Badge tone="neutral">{copy.usage}: {detail.data.usage.steps ?? 0} steps</Badge>
              {detail.data.error ? <Badge tone="danger">{detail.data.error}</Badge> : null}
            </div>
            <h3 style={{ fontSize: 13, marginBottom: 8 }}>{copy.steps}</h3>
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>#</th><th>Handler</th><th>{copy.status}</th><th>{copy.attempts}</th><th>{copy.stepOutput}</th></tr></thead>
                <tbody>
                  {detail.data.steps.map((step) => (
                    <tr key={step.id}>
                      <td className="mono">{step.step_index + 1}</td>
                      <td className="mono" style={{ fontSize: 11.5 }}>{step.handler}</td>
                      <td><Badge tone={step.status === "succeeded" ? "success" : step.status === "failed" ? "danger" : "neutral"}>{step.status}</Badge></td>
                      <td>{step.attempts}</td>
                      <td><span className="muted" style={{ fontSize: 11.5 }}>{Object.keys(step.output).length ? Object.keys(step.output).slice(0, 4).join(", ") : "—"}</span></td>
                    </tr>
                  ))}
                  {!detail.data.steps.length ? <tr><td colSpan={5}><EmptyState title={copy.noSteps} /></td></tr> : null}
                </tbody>
              </table>
            </div>
            <h3 style={{ fontSize: 13, margin: "16px 0 8px" }}>{copy.events}</h3>
            <ul className="list-reset" style={{ display: "grid", gap: 4, maxHeight: 220, overflow: "auto" }}>
              {detail.data.events.map((event) => (
                <li key={event.id} style={{ display: "flex", justifyContent: "space-between", gap: 8, fontSize: 11.5 }}>
                  <span className="mono">{event.event_type}</span>
                  <span className="muted">{formatDateTime(event.at)}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
