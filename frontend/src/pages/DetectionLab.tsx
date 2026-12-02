import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, GitBranch, Play, Plus, RefreshCw, ShieldCheck } from "lucide-react";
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
  datasets: number;
  backtests: number;
  versions: number;
  versions_by_status: Record<string, number>;
  approved_precision: number;
  approved_recall: number;
  latest_backtest_status: string | null;
}

interface Dataset {
  id: string;
  name: string;
  description: string | null;
  kind: string;
  event_count: number;
  label_counts: Record<string, number>;
  created_at: string;
}

interface Backtest {
  id: string;
  rule_id: string;
  dataset_id: string;
  status: string;
  samples: number;
  labelled_samples: number;
  confusion: Record<string, number>;
  metrics: Record<string, number>;
  duration_ms: number;
  created_at: string;
}

interface Rule {
  id: string;
  name: string;
  version: number;
  status: string;
  definition: Record<string, unknown>;
}

interface Version {
  id: string;
  rule_id: string;
  version: number;
  status: string;
  backtest_id: string | null;
  created_by: string | null;
  approved_by: string | null;
  approved_at: string | null;
  created_at: string;
}

type Tab = "datasets" | "backtests" | "versions";

const COPY = {
  es: {
    eyebrow: "Detección · Calidad",
    title: "Laboratorio de detección",
    subtitle: "Datasets etiquetados, backtesting reproducible, versiones aprobadas y promoción explícita. Ninguna regla se despliega automáticamente.",
    refresh: "Actualizar",
    datasets: "Datasets",
    backtests: "Backtests",
    versions: "Versiones",
    precision: "Precisión media aprobada",
    recall: "Recall medio aprobado",
    latest: "Último backtest",
    addDataset: "Nuevo dataset",
    datasetName: "Nombre",
    eventIds: "IDs de eventos",
    eventIdsHint: "Separados por comas. Deben existir en esta organización.",
    labels: "Etiquetas JSON",
    labelsHint: '{"123":"malicious","124":"benign"}',
    datasetCreated: "Dataset creado",
    createError: "No se pudo crear el dataset",
    runBacktest: "Ejecutar backtest",
    rule: "Regla",
    dataset: "Dataset",
    definition: "Definición (opcional)",
    definitionHint: "Si se omite, se usa la definición viva de la regla.",
    run: "Ejecutar",
    backtestDone: "Backtest completado",
    backtestError: "El backtest falló",
    confusion: "Matriz",
    metrics: "Métricas",
    samples: "Muestras",
    labelled: "Etiquetadas",
    emptyDatasets: "Sin datasets",
    emptyDatasetsDesc: "Crea un dataset etiquetado a partir de eventos históricos.",
    emptyBacktests: "Sin backtests",
    emptyBacktestsDesc: "Ejecuta una definición contra un dataset para obtener métricas.",
    emptyVersions: "Sin versiones",
    emptyVersionsDesc: "Selecciona una regla y crea una versión candidata.",
    selectRule: "Selecciona una regla",
    createVersion: "Crear versión candidata",
    versionCreated: "Versión candidata creada",
    versionError: "No se pudo crear la versión",
    approve: "Aprobar",
    promote: "Promover a producción",
    promoteHint: "La promoción es una acción explícita y auditada. Solo versiones aprobadas.",
    approved: "Versión aprobada",
    promoted: "Versión promovida",
    approveError: "No se pudo aprobar",
    promoteError: "No se pudo promover",
    backtest: "Backtest",
    minPrecision: "Precisión mínima",
    minRecall: "Recall mínimo",
    creator: "Autor",
    approver: "Aprobador",
    status: "Estado",
    version: "Versión",
    created: "Creada",
    applyThreshold: "Aplicar umbral",
    applied: "Umbral aplicado",
    no: "No",
  },
  en: {
    eyebrow: "Detection · Quality",
    title: "Detection laboratory",
    subtitle: "Labelled datasets, reproducible backtesting, approved versions and explicit promotion. No rule is auto-deployed.",
    refresh: "Refresh",
    datasets: "Datasets",
    backtests: "Backtests",
    versions: "Versions",
    precision: "Approved mean precision",
    recall: "Approved mean recall",
    latest: "Latest backtest",
    addDataset: "New dataset",
    datasetName: "Name",
    eventIds: "Event IDs",
    eventIdsHint: "Comma separated. They must exist in this organization.",
    labels: "Labels JSON",
    labelsHint: '{"123":"malicious","124":"benign"}',
    datasetCreated: "Dataset created",
    createError: "Could not create dataset",
    runBacktest: "Run backtest",
    rule: "Rule",
    dataset: "Dataset",
    definition: "Definition (optional)",
    definitionHint: "If omitted, the rule's live definition is used.",
    run: "Run",
    backtestDone: "Backtest completed",
    backtestError: "Backtest failed",
    confusion: "Confusion",
    metrics: "Metrics",
    samples: "Samples",
    labelled: "Labelled",
    emptyDatasets: "No datasets",
    emptyDatasetsDesc: "Create a labelled dataset from historical events.",
    emptyBacktests: "No backtests",
    emptyBacktestsDesc: "Run a definition against a dataset to obtain metrics.",
    emptyVersions: "No versions",
    emptyVersionsDesc: "Select a rule and create a candidate version.",
    selectRule: "Select a rule",
    createVersion: "Create candidate version",
    versionCreated: "Candidate version created",
    versionError: "Could not create version",
    approve: "Approve",
    promote: "Promote to production",
    promoteHint: "Promotion is an explicit, audited action. Approved versions only.",
    approved: "Version approved",
    promoted: "Version promoted",
    approveError: "Approval failed",
    promoteError: "Promotion failed",
    backtest: "Backtest",
    minPrecision: "Minimum precision",
    minRecall: "Minimum recall",
    creator: "Author",
    approver: "Approver",
    status: "Status",
    version: "Version",
    created: "Created",
    applyThreshold: "Apply threshold",
    applied: "Threshold applied",
    no: "No",
  },
};

export function DetectionLabPage() {
  const { lang } = useI18n();
  const copy = COPY[lang];
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<Tab>("datasets");
  const [datasetOpen, setDatasetOpen] = useState(false);
  const [datasetDraft, setDatasetDraft] = useState({ name: "", event_ids: "", labels: "{}" });
  const [ruleId, setRuleId] = useState("");
  const [datasetId, setDatasetId] = useState("");
  const [definition, setDefinition] = useState("");
  const [versionRuleId, setVersionRuleId] = useState("");
  const [approveVersion, setApproveVersion] = useState<Version | null>(null);
  const [approveBacktest, setApproveBacktest] = useState("");
  const [minPrecision, setMinPrecision] = useState("0.7");
  const [minRecall, setMinRecall] = useState("0.6");

  const summary = useQuery({ queryKey: ["lab", "summary"], queryFn: () => api.get<Summary>("/siem/lab/summary") });
  const datasets = useQuery({ queryKey: ["lab", "datasets"], queryFn: () => api.get<Page<Dataset>>("/siem/lab/datasets", { page_size: 100 }) });
  const backtests = useQuery({ queryKey: ["lab", "backtests"], queryFn: () => api.get<Page<Backtest>>("/siem/lab/backtests", { page_size: 100 }) });
  const rules = useQuery({ queryKey: ["lab", "rules"], queryFn: () => api.get<Page<Rule>>("/siem/rules", { page_size: 200 }) });
  const versions = useQuery({
    queryKey: ["lab", "versions", versionRuleId],
    queryFn: () => api.get<Version[]>(`/siem/rules/${versionRuleId}/versions`),
    enabled: Boolean(versionRuleId),
  });

  const createDataset = useMutation({
    mutationFn: () => {
      const ids = datasetDraft.event_ids.split(",").map((item) => Number(item.trim())).filter((item) => Number.isInteger(item) && item > 0);
      const labels = JSON.parse(datasetDraft.labels || "{}") as Record<string, string>;
      return api.post<Dataset>("/siem/lab/datasets", {
        name: datasetDraft.name.trim(),
        description: "Created from the detection laboratory UI",
        kind: "backtest",
        event_ids: ids,
        labels,
      });
    },
    onSuccess: () => {
      toast.push(copy.datasetCreated, "success");
      setDatasetOpen(false);
      setDatasetDraft({ name: "", event_ids: "", labels: "{}" });
      queryClient.invalidateQueries({ queryKey: ["lab"] });
    },
    onError: (error) => toast.push(`${copy.createError}: ${errorMessage(error)}`, "error"),
  });

  const runBacktest = useMutation({
    mutationFn: () => {
      const parsed = definition.trim() ? (JSON.parse(definition) as Record<string, unknown>) : undefined;
      return api.post<Backtest>("/siem/lab/backtests", { rule_id: ruleId, dataset_id: datasetId, definition: parsed });
    },
    onSuccess: () => {
      toast.push(copy.backtestDone, "success");
      queryClient.invalidateQueries({ queryKey: ["lab"] });
    },
    onError: (error) => toast.push(`${copy.backtestError}: ${errorMessage(error)}`, "error"),
  });

  const createVersion = useMutation({
    mutationFn: () => api.post<Version>(`/siem/rules/${versionRuleId}/versions`, { notes: "Candidate from detection lab" }),
    onSuccess: () => {
      toast.push(copy.versionCreated, "success");
      queryClient.invalidateQueries({ queryKey: ["lab"] });
    },
    onError: (error) => toast.push(`${copy.versionError}: ${errorMessage(error)}`, "error"),
  });

  const approve = useMutation({
    mutationFn: () =>
      api.post<Version>(`/siem/lab/versions/${approveVersion?.id}/approve`, {
        backtest_id: approveBacktest,
        min_precision: Number(minPrecision),
        min_recall: Number(minRecall),
      }),
    onSuccess: () => {
      toast.push(copy.approved, "success");
      setApproveVersion(null);
      queryClient.invalidateQueries({ queryKey: ["lab"] });
    },
    onError: (error) => toast.push(`${copy.approveError}: ${errorMessage(error)}`, "error"),
  });

  const promote = useMutation({
    mutationFn: (version: Version) => api.post(`/siem/rules/${version.rule_id}/promote`, { version_id: version.id }),
    onSuccess: () => {
      toast.push(copy.promoted, "success");
      queryClient.invalidateQueries({ queryKey: ["lab"] });
    },
    onError: (error) => toast.push(`${copy.promoteError}: ${errorMessage(error)}`, "error"),
  });

  const ruleName = useMemo(() => new Map((rules.data?.items ?? []).map((rule) => [rule.id, rule.name])), [rules.data]);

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

  const datasetColumns: Column<Dataset>[] = [
    { key: "name", header: copy.datasetName, render: (row) => <div><strong>{row.name}</strong><div className="muted" style={{ fontSize: 11 }}>{row.kind}</div></div> },
    { key: "events", header: copy.eventIds, render: (row) => row.event_count.toLocaleString() },
    { key: "labels", header: copy.labels, render: (row) => Object.entries(row.label_counts).map(([label, count]) => <Badge key={label} tone={label === "malicious" ? "danger" : label === "benign" ? "success" : "neutral"}>{label}: {count}</Badge>) },
    { key: "created", header: copy.created, render: (row) => formatDateTime(row.created_at) },
  ];

  const backtestColumns: Column<Backtest>[] = [
    { key: "rule", header: copy.rule, render: (row) => <span>{ruleName.get(row.rule_id) ?? row.rule_id.slice(0, 8)}</span> },
    { key: "status", header: copy.status, render: (row) => <Badge tone={row.status === "passed" ? "success" : "warning"}>{row.status}</Badge> },
    { key: "samples", header: copy.samples, render: (row) => `${row.labelled_samples}/${row.samples}` },
    { key: "precision", header: "P", render: (row) => `${Math.round((row.metrics.precision ?? 0) * 100)}%` },
    { key: "recall", header: "R", render: (row) => `${Math.round((row.metrics.recall ?? 0) * 100)}%` },
    { key: "f1", header: "F1", render: (row) => `${Math.round((row.metrics.f1 ?? 0) * 100)}%` },
    { key: "confusion", header: copy.confusion, render: (row) => <span className="mono" style={{ fontSize: 10.5 }}>TP{row.confusion.tp ?? 0} FP{row.confusion.fp ?? 0} FN{row.confusion.fn ?? 0} TN{row.confusion.tn ?? 0}</span> },
    { key: "created", header: copy.created, render: (row) => formatDateTime(row.created_at) },
  ];

  const versionColumns: Column<Version>[] = [
    { key: "version", header: copy.version, render: (row) => <span className="mono">v{row.version}</span> },
    { key: "status", header: copy.status, render: (row) => <Badge tone={row.status === "approved" ? "success" : row.status === "rejected" ? "danger" : "warning"}>{row.status}</Badge> },
    { key: "creator", header: copy.creator, render: (row) => row.created_by ?? "—" },
    { key: "approver", header: copy.approver, render: (row) => row.approved_by ?? "—" },
    { key: "created", header: copy.created, render: (row) => formatDateTime(row.created_at) },
    {
      key: "actions",
      header: "",
      align: "right",
      render: (row) => (
        <div style={{ display: "flex", gap: 6, justifyContent: "flex-end", flexWrap: "wrap" }}>
          <Button size="sm" variant="ghost" icon={ShieldCheck} disabled={row.status !== "draft"} onClick={() => {
            setApproveVersion(row);
            const candidate = backtests.data?.items.find((item) => item.rule_id === row.rule_id);
            setApproveBacktest(candidate?.id ?? "");
          }}>{copy.approve}</Button>
          <Button size="sm" icon={GitBranch} disabled={row.status !== "approved"} loading={promote.isPending} onClick={() => promote.mutate(row)}>{copy.promote}</Button>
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
        actions={<Button icon={RefreshCw} onClick={() => { summary.refetch(); datasets.refetch(); backtests.refetch(); rules.refetch(); versions.refetch(); }}>{copy.refresh}</Button>}
      />

      <div className="grid kpi-grid" style={{ marginBottom: 16 }}>
        <Kpi label={copy.datasets} value={data.datasets} icon={FlaskConical} />
        <Kpi label={copy.backtests} value={data.backtests} icon={Play} />
        <Kpi label={copy.versions} value={data.versions} icon={GitBranch} />
        <Kpi label={copy.precision} value={`${Math.round(data.approved_precision * 100)}%`} tone="success" icon={ShieldCheck} />
        <Kpi label={copy.recall} value={`${Math.round(data.approved_recall * 100)}%`} tone="success" icon={ShieldCheck} />
      </div>

      <Tabs
        items={[{ key: "datasets", label: copy.datasets, count: data.datasets }, { key: "backtests", label: copy.backtests, count: data.backtests }, { key: "versions", label: copy.versions, count: data.versions }]}
        value={tab}
        onChange={setTab}
        ariaLabel={copy.title}
      />

      {tab === "datasets" ? (
        <Card title={copy.datasets} actions={<Button variant="primary" size="sm" icon={Plus} onClick={() => setDatasetOpen(true)}>{copy.addDataset}</Button>}>
          <DataTable columns={datasetColumns} rows={datasets.data?.items} rowKey={(row) => row.id} loading={datasets.isLoading} error={datasets.error ? <ErrorBanner message={errorMessage(datasets.error)} onRetry={() => datasets.refetch()} /> : undefined} empty={<EmptyState title={copy.emptyDatasets} description={copy.emptyDatasetsDesc} />} />
        </Card>
      ) : null}

      {tab === "backtests" ? (
        <div className="grid" style={{ gridTemplateColumns: "minmax(0, 2fr) minmax(300px, 1fr)", gap: 16 }}>
          <Card title={copy.backtests}>
            <DataTable columns={backtestColumns} rows={backtests.data?.items} rowKey={(row) => row.id} loading={backtests.isLoading} error={backtests.error ? <ErrorBanner message={errorMessage(backtests.error)} onRetry={() => backtests.refetch()} /> : undefined} empty={<EmptyState title={copy.emptyBacktests} description={copy.emptyBacktestsDesc} />} />
          </Card>
          <Card title={copy.runBacktest}>
            <Field label={copy.rule}>
              <Select value={ruleId} onChange={(event) => setRuleId(event.target.value)}>
                <option value="">—</option>
                {(rules.data?.items ?? []).map((rule) => <option key={rule.id} value={rule.id}>{rule.name} · v{rule.version}</option>)}
              </Select>
            </Field>
            <Field label={copy.dataset}>
              <Select value={datasetId} onChange={(event) => setDatasetId(event.target.value)}>
                <option value="">—</option>
                {(datasets.data?.items ?? []).map((dataset) => <option key={dataset.id} value={dataset.id}>{dataset.name} ({dataset.event_count})</option>)}
              </Select>
            </Field>
            <Field label={copy.definition} hint={copy.definitionHint}>
              <Textarea rows={6} className="mono" value={definition} onChange={(event) => setDefinition(event.target.value)} placeholder='{"selection":{"message":{"contains":"failed login"}},"condition":"and"}' />
            </Field>
            <Button variant="primary" icon={Play} loading={runBacktest.isPending} disabled={!ruleId || !datasetId} onClick={() => runBacktest.mutate()}>{copy.run}</Button>
          </Card>
        </div>
      ) : null}

      {tab === "versions" ? (
        <div className="grid" style={{ gridTemplateColumns: "minmax(0, 2fr) minmax(300px, 1fr)", gap: 16 }}>
          <Card title={copy.versions} actions={<Badge>{versions.data?.length ?? 0}</Badge>}>
            {versions.error ? <ErrorBanner message={errorMessage(versions.error)} onRetry={() => versions.refetch()} /> : null}
            <DataTable
              columns={versionColumns}
              rows={versions.data}
              rowKey={(row) => row.id}
              loading={versions.isLoading}
              empty={<EmptyState title={versionRuleId ? copy.emptyVersions : copy.selectRule} description={versionRuleId ? copy.emptyVersionsDesc : undefined} />}
            />
          </Card>
          <Card title={copy.createVersion}>
            <Field label={copy.rule}>
              <Select value={versionRuleId} onChange={(event) => setVersionRuleId(event.target.value)}>
                <option value="">—</option>
                {(rules.data?.items ?? []).map((rule) => <option key={rule.id} value={rule.id}>{rule.name} · v{rule.version}</option>)}
              </Select>
            </Field>
            <Button icon={Plus} loading={createVersion.isPending} disabled={!versionRuleId} onClick={() => createVersion.mutate()}>{copy.createVersion}</Button>
            <p className="muted" style={{ fontSize: 12, marginTop: 12 }}>{copy.promoteHint}</p>
          </Card>
        </div>
      ) : null}

      <Modal open={datasetOpen} onClose={() => setDatasetOpen(false)} title={copy.addDataset} size="lg" footer={
        <>
          <Button variant="ghost" onClick={() => setDatasetOpen(false)}>Cancel</Button>
          <Button variant="primary" icon={Plus} loading={createDataset.isPending} disabled={!datasetDraft.name || !datasetDraft.event_ids} onClick={() => createDataset.mutate()}>{copy.addDataset}</Button>
        </>
      }>
        <Field label={copy.datasetName}><Input value={datasetDraft.name} onChange={(event) => setDatasetDraft({ ...datasetDraft, name: event.target.value })} /></Field>
        <Field label={copy.eventIds} hint={copy.eventIdsHint}><Input value={datasetDraft.event_ids} onChange={(event) => setDatasetDraft({ ...datasetDraft, event_ids: event.target.value })} placeholder="1, 2, 3, 4" /></Field>
        <Field label={copy.labels} hint={copy.labelsHint}><Textarea rows={6} className="mono" value={datasetDraft.labels} onChange={(event) => setDatasetDraft({ ...datasetDraft, labels: event.target.value })} /></Field>
      </Modal>

      <Modal open={approveVersion !== null} onClose={() => setApproveVersion(null)} title={copy.approve} footer={
        <>
          <Button variant="ghost" onClick={() => setApproveVersion(null)}>Cancel</Button>
          <Button variant="primary" icon={ShieldCheck} loading={approve.isPending} disabled={!approveBacktest} onClick={() => approve.mutate()}>{copy.approve}</Button>
        </>
      }>
        <Field label={copy.backtest}>
          <Select value={approveBacktest} onChange={(event) => setApproveBacktest(event.target.value)}>
            <option value="">—</option>
            {(backtests.data?.items ?? []).filter((item) => item.rule_id === approveVersion?.rule_id).map((item) => (
              <option key={item.id} value={item.id}>v{item.id.slice(0, 8)} · P{Math.round((item.metrics.precision ?? 0) * 100)} / R{Math.round((item.metrics.recall ?? 0) * 100)}</option>
            ))}
          </Select>
        </Field>
        <div className="grid" style={{ gridTemplateColumns: "1fr 1fr" }}>
          <Field label={copy.minPrecision}><Input type="number" min={0} max={1} step={0.05} value={minPrecision} onChange={(event) => setMinPrecision(event.target.value)} /></Field>
          <Field label={copy.minRecall}><Input type="number" min={0} max={1} step={0.05} value={minRecall} onChange={(event) => setMinRecall(event.target.value)} /></Field>
        </div>
      </Modal>
    </div>
  );
}
