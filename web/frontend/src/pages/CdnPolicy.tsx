/**
 * CDN Политики — шейпинг и drop подтверждённо немобильных клиентов на
 * CDN-инбаундах (listen ::1). Показывает ноды с такими инбаундами, даёт
 * включить правило на инбаунд (shape с лимитом или drop через TCP RST),
 * сохраняет политику в plugin_settings и гонит set_cdn_policy на агенты.
 *
 * Черновик правок локальный: кнопка «Сохранить изменения» активна только
 * при расхождении с сохранённой политикой и прошедшей валидации; уход
 * со страницы с несохранёнными правками перехватывается beforeunload.
 * Мутации — под правом nodes:edit.
 */
import { useEffect, useMemo, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import {
  cdnPolicyApi,
  type CdnAction,
  type CdnNode,
  type CdnPolicySettings,
} from '@/api/cdnPolicy'
import { useHasPermission } from '@/components/PermissionGate'
import { useFormatters } from '@/lib/useFormatters'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { Switch } from '@/components/ui/switch'
import { Checkbox } from '@/components/ui/checkbox'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter,
} from '@/components/ui/dialog'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import {
  Gauge, RefreshCw, Save, Search, X, AlertTriangle, Eye, Loader2, Info,
} from '@/components/brand/icons'
import { cn } from '@/lib/utils'

const MIN_RATE = 64
const MAX_RATE = 1_000_000
const RATE_PRESETS = [512, 1024, 2048, 5120]
/** Аномалия очереди: max(down_last − now) выше горизонта 2 с (§13.5 ТЗ) */
const QUEUE_LAG_ANOMALY_S = 2

interface DraftRule {
  action: CdnAction
  /** строка инпута; для drop не используется */
  rate: string
}

/** node_uuid → port → правило; само наличие записи = чекбокс включён */
type Draft = Record<string, Record<number, DraftRule>>

function draftFromSettings(settings: CdnPolicySettings): Draft {
  const draft: Draft = {}
  for (const entry of settings.policy) {
    draft[entry.node_uuid] = {}
    for (const i of entry.inbounds) {
      draft[entry.node_uuid][i.port] = {
        action: i.action,
        rate: i.action === 'shape' ? String(i.rate_kbit || '') : '',
      }
    }
  }
  return draft
}

function rateValid(rule: DraftRule): boolean {
  if (rule.action !== 'shape') return true
  const v = Number(rule.rate)
  return Number.isInteger(v) && v >= MIN_RATE && v <= MAX_RATE
}

function nodeHasError(node: CdnNode): boolean {
  const s = node.status
  return !!(s && (s.error || s.drop_error || (s.queue_lag_s ?? 0) > QUEUE_LAG_ANOMALY_S))
}

export default function CdnPolicy() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const canEdit = useHasPermission('nodes', 'edit')
  const { formatTimeAgo } = useFormatters()

  const [enabled, setEnabled] = useState(false)
  const [draft, setDraft] = useState<Draft>({})
  const [dirty, setDirty] = useState(false)
  const [search, setSearch] = useState('')
  const [tab, setTab] = useState<'all' | 'rules' | 'errors'>('all')
  const [ipsNode, setIpsNode] = useState<CdnNode | null>(null)
  const [resetOpen, setResetOpen] = useState(false)

  const { data, isLoading } = useQuery({
    queryKey: ['cdn-policy'],
    queryFn: cdnPolicyApi.state,
    refetchInterval: 30_000,
  })

  // Черновик подхватывает сохранённое, пока админ ничего не трогал;
  // фоновые обновления (тик 30 с) не затирают его правки
  useEffect(() => {
    if (data && !dirty) {
      setEnabled(data.settings.enabled)
      setDraft(draftFromSettings(data.settings))
    }
  }, [data, dirty])

  useEffect(() => {
    if (!dirty) return
    const handler = (e: BeforeUnloadEvent) => { e.preventDefault() }
    window.addEventListener('beforeunload', handler)
    return () => window.removeEventListener('beforeunload', handler)
  }, [dirty])

  const mutate = (fn: (prev: Draft) => Draft) => {
    setDraft((prev) => fn(prev))
    setDirty(true)
  }

  const toggleInbound = (node: CdnNode, port: number, on: boolean) =>
    mutate((prev) => {
      const next = { ...prev, [node.node_uuid]: { ...(prev[node.node_uuid] || {}) } }
      if (on) next[node.node_uuid][port] = { action: 'shape', rate: '1024' }
      else delete next[node.node_uuid][port]
      return next
    })

  const setRule = (nodeUuid: string, port: number, patch: Partial<DraftRule>) =>
    mutate((prev) => ({
      ...prev,
      [nodeUuid]: { ...(prev[nodeUuid] || {}), [port]: { ...prev[nodeUuid]?.[port], ...patch } as DraftRule },
    }))

  const invalidKeys = useMemo(() => {
    const bad = new Set<string>()
    for (const [nodeUuid, ports] of Object.entries(draft)) {
      for (const [port, rule] of Object.entries(ports)) {
        if (!rateValid(rule)) bad.add(`${nodeUuid}:${port}`)
      }
    }
    return bad
  }, [draft])

  const save = useMutation({
    mutationFn: () => {
      const nodes = data?.nodes ?? []
      const policy = Object.entries(draft)
        .map(([node_uuid, ports]) => ({
          node_uuid,
          inbounds: Object.entries(ports).map(([port, rule]) => {
            const p = Number(port)
            const tag = nodes.find((n) => n.node_uuid === node_uuid)
              ?.inbounds.find((i) => i.port === p)?.tag ?? ''
            return {
              tag, port: p, action: rule.action,
              rate_kbit: rule.action === 'shape' ? Number(rule.rate) : 0,
            }
          }),
        }))
        .filter((e) => e.inbounds.length > 0)
      return cdnPolicyApi.save({ enabled, policy })
    },
    onSuccess: () => {
      setDirty(false)
      qc.invalidateQueries({ queryKey: ['cdn-policy'] })
      toast.success(t('cdnPolicy.toast.saved'))
    },
    onError: (e: { response?: { data?: { detail?: string } } }) =>
      toast.error(e.response?.data?.detail || t('common.error')),
  })

  const sync = useMutation({
    mutationFn: cdnPolicyApi.sync,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['cdn-policy'] })
      toast.success(t('cdnPolicy.toast.syncSent'))
    },
    onError: (e: { response?: { data?: { detail?: string } } }) =>
      toast.error(e.response?.data?.detail || t('common.error')),
  })

  const resetAll = () => {
    setDraft({})
    setDirty(true)
    setResetOpen(false)
    toast.success(t('cdnPolicy.toast.resetDraft'))
  }

  const nodes = data?.nodes ?? []
  const query = search.trim().toLowerCase()
  const hasRules = (n: CdnNode) => Object.keys(draft[n.node_uuid] || {}).length > 0
  const visible = nodes.filter((n) => {
    if (tab === 'rules' && !hasRules(n)) return false
    if (tab === 'errors' && !nodeHasError(n)) return false
    if (!query) return true
    return !!(
      n.name?.toLowerCase().includes(query) ||
      n.address?.toLowerCase().includes(query) ||
      n.inbounds.some((i) => i.tag.toLowerCase().includes(query) || String(i.port).includes(query))
    )
  })

  const readyNodes = nodes.filter((n) => n.agent.supported).length
  const errNodes = nodes.filter(nodeHasError).length
  const lastTick = nodes.reduce<string | null>((acc, n) => {
    const at = n.status?.at
    return at && (!acc || at > acc) ? at : acc
  }, null)

  return (
    <div className="space-y-6">
      <div className="page-header">
        <div>
          <h1 className="page-header-title flex items-center gap-2">
            <Gauge className="w-5 h-5 text-primary-400" />
            {t('cdnPolicy.title')}
          </h1>
          <p className="text-dark-200 mt-1 text-sm md:text-base">{t('cdnPolicy.subtitle')}</p>
        </div>
        <div className="flex items-center gap-2 self-start sm:self-auto flex-wrap">
          <label className="flex items-center gap-2 px-3 h-9 rounded-md border border-[var(--glass-border)] bg-[var(--glass-bg)]">
            <Switch
              checked={enabled}
              disabled={!canEdit}
              onCheckedChange={(v) => { setEnabled(v); setDirty(true) }}
            />
            <span className="text-sm">{t('cdnPolicy.enabledSwitch')}</span>
          </label>
          <Button
            variant="secondary"
            disabled={!canEdit || sync.isPending}
            onClick={() => sync.mutate()}
          >
            {sync.isPending
              ? <Loader2 className="w-4 h-4 mr-2 animate-spin" />
              : <RefreshCw className="w-4 h-4 mr-2" />}
            <span className="hidden sm:inline">{t('cdnPolicy.syncNow')}</span>
          </Button>
          <Button
            disabled={!canEdit || !dirty || invalidKeys.size > 0 || save.isPending}
            onClick={() => save.mutate()}
          >
            {save.isPending
              ? <Loader2 className="w-4 h-4 mr-2 animate-spin" />
              : <Save className="w-4 h-4 mr-2" />}
            <span className="hidden sm:inline">{t('cdnPolicy.save')}</span>
          </Button>
        </div>
      </div>

      {/* KPI */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 md:gap-4">
        <Card className="text-center">
          <div className="p-4">
            <p className="text-xs text-dark-200">{t('cdnPolicy.kpi.nodes')}</p>
            <p className="text-xl md:text-2xl font-bold text-primary-400 mt-1">
              {isLoading ? '–' : `${readyNodes} / ${nodes.length}`}
            </p>
            {!isLoading && readyNodes < nodes.length && (
              <p className="text-[10px] text-amber-400 mt-0.5">
                {t('cdnPolicy.kpi.nodesOutdated', { count: nodes.length - readyNodes })}
              </p>
            )}
          </div>
        </Card>
        <Card className="text-center">
          <div className="p-4">
            <p className="text-xs text-dark-200">{t('cdnPolicy.kpi.rules')}</p>
            <p className="text-xl md:text-2xl font-bold text-white mt-1">
              {isLoading ? '–' : (data?.kpi.rules_shape ?? 0) + (data?.kpi.rules_drop ?? 0)}
            </p>
            {!isLoading && (
              <p className="text-[10px] text-dark-300 mt-0.5">
                {t('cdnPolicy.kpi.rulesSplit', {
                  shape: data?.kpi.rules_shape ?? 0,
                  drop: data?.kpi.rules_drop ?? 0,
                })}
              </p>
            )}
          </div>
        </Card>
        <Card className="text-center">
          <div className="p-4">
            <p className="text-xs text-dark-200">{t('cdnPolicy.kpi.allowlist')}</p>
            <p className="text-xl md:text-2xl font-bold text-green-400 mt-1">
              {isLoading ? '–' : data?.kpi.allowlist_ips ?? 0}
            </p>
            <p className="text-[10px] text-dark-300 mt-0.5">{t('cdnPolicy.kpi.allowlistHint')}</p>
          </div>
        </Card>
        <Card className="text-center">
          <div className="p-4">
            <p className="text-xs text-dark-200">{t('cdnPolicy.kpi.sync')}</p>
            <p className={cn(
              'text-base md:text-lg font-bold mt-1.5',
              errNodes > 0 ? 'text-red-400' : 'text-green-400',
            )}>
              {isLoading ? '–' : errNodes > 0 ? t('cdnPolicy.kpi.syncErrors') : t('cdnPolicy.kpi.syncOk')}
            </p>
            {lastTick && (
              <p className="text-[10px] text-dark-300 mt-0.5">
                {t('cdnPolicy.kpi.lastTick', { ago: formatTimeAgo(lastTick) })}
              </p>
            )}
          </div>
        </Card>
      </div>

      {/* Фильтры и массовые действия */}
      {!isLoading && nodes.length > 0 && (
        <div className="flex items-center gap-2 flex-wrap">
          <div className="relative w-full sm:w-64">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-dark-300 pointer-events-none" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t('cdnPolicy.filter.search')}
              className="h-8 pl-8 text-xs"
              aria-label={t('cdnPolicy.filter.search')}
            />
          </div>
          <div className="flex rounded-lg border border-[var(--glass-border)] p-0.5 bg-[var(--glass-bg)]">
            {(['all', 'rules', 'errors'] as const).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => setTab(key)}
                className={cn(
                  'px-3 py-1 rounded-md text-xs transition-colors',
                  tab === key
                    ? 'bg-primary-500/20 text-primary-300'
                    : 'text-muted-foreground hover:text-white',
                )}
              >
                {t(`cdnPolicy.tabs.${key}`, {
                  count: key === 'all' ? nodes.length
                    : key === 'rules' ? nodes.filter(hasRules).length
                    : errNodes,
                })}
              </button>
            ))}
          </div>
          {canEdit && (
            <Button
              variant="ghost"
              size="sm"
              className="h-8 px-2 text-xs text-red-400 hover:text-red-300 ml-auto"
              onClick={() => setResetOpen(true)}
            >
              <X className="w-3.5 h-3.5 mr-1" />
              {t('cdnPolicy.resetAll')}
            </Button>
          )}
        </div>
      )}

      {/* Сетка карточек нод */}
      {isLoading ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {[1, 2].map((i) => <Skeleton key={i} className="h-56 w-full" />)}
        </div>
      ) : visible.length === 0 ? (
        <Card className="text-center py-12">
          <Gauge className="w-12 h-12 text-dark-300 mx-auto mb-3" />
          <p className="text-dark-200">
            {nodes.length === 0 ? t('cdnPolicy.noNodes') : t('cdnPolicy.nothingFound')}
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {visible.map((node) => (
            <NodeCardView
              key={node.node_uuid}
              node={node}
              rules={draft[node.node_uuid] || {}}
              locked={!node.agent.supported}
              canEdit={canEdit}
              invalidKeys={invalidKeys}
              onToggle={(port, on) => toggleInbound(node, port, on)}
              onRule={(port, patch) => setRule(node.node_uuid, port, patch)}
              onShowIps={() => setIpsNode(node)}
            />
          ))}
        </div>
      )}

      {/* Памятка (п. 9.1 и 7.2 ТЗ) */}
      <Card className="p-4 text-sm text-dark-200 leading-relaxed">
        <p className="font-medium text-white flex items-center gap-1.5 mb-1.5">
          <Info className="w-4 h-4 text-primary-400" />
          {t('cdnPolicy.memo.title')}
        </p>
        <ul className="list-disc ml-5 space-y-1 text-xs md:text-sm">
          <li>{t('cdnPolicy.memo.failOpen')}</li>
          <li>{t('cdnPolicy.memo.pingDrop')}</li>
        </ul>
      </Card>

      {/* Модалка Allowlist ноды */}
      {ipsNode && (
        <AllowlistDialog node={ipsNode} onClose={() => setIpsNode(null)} />
      )}

      <ConfirmDialog
        open={resetOpen}
        onOpenChange={setResetOpen}
        title={t('cdnPolicy.reset.title')}
        description={t('cdnPolicy.reset.description')}
        confirmLabel={t('cdnPolicy.reset.confirm')}
        variant="destructive"
        onConfirm={resetAll}
      />
    </div>
  )
}

// ── Карточка ноды ────────────────────────────────────────────────

function NodeCardView({
  node, rules, locked, canEdit, invalidKeys, onToggle, onRule, onShowIps,
}: {
  node: CdnNode
  rules: Record<number, DraftRule>
  locked: boolean
  canEdit: boolean
  invalidKeys: Set<string>
  onToggle: (port: number, on: boolean) => void
  onRule: (port: number, patch: Partial<DraftRule>) => void
  onShowIps: () => void
}) {
  const { t } = useTranslation()
  const { formatTimeAgo } = useFormatters()
  const status = node.status
  const lag = status?.queue_lag_s ?? 0
  const totalClients = node.inbounds.reduce((sum, i) => sum + i.clients, 0)

  return (
    <Card className={cn(
      'p-4',
      locked && 'opacity-55',
      (status?.error || status?.drop_error) && 'border-red-500/40',
    )}>
      {/* Шапка */}
      <div className="flex items-start justify-between gap-2 pb-3 mb-3 border-b border-[var(--glass-border)]">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-semibold text-white truncate">{node.name || node.node_uuid}</span>
            <Badge variant="outline" className="font-mono text-[10px] px-1.5 py-0 h-5">
              v{node.agent.version || '?'}
            </Badge>
          </div>
          <p className="text-[11px] text-dark-300 mt-0.5 truncate">
            {node.address} · {t('cdnPolicy.node.inboundsOnLo', { count: node.inbounds.length })}
          </p>
        </div>
        <div className="flex items-center gap-1.5 flex-shrink-0 flex-wrap justify-end">
          {lag > QUEUE_LAG_ANOMALY_S && (
            <Badge variant="outline" className="border-red-500/40 bg-red-500/10 text-red-300 text-[10px] px-1.5 py-0 h-5">
              {t('cdnPolicy.node.queueLag', { lag: lag.toFixed(1) })}
            </Badge>
          )}
          {status?.error || status?.drop_error ? (
            <Badge
              variant="outline"
              className="border-red-500/40 bg-red-500/10 text-red-300 text-[10px] px-1.5 py-0 h-5 max-w-56 truncate"
              title={status.error || status.drop_error || ''}
            >
              {status.error || status.drop_error}
            </Badge>
          ) : status ? (
            <Badge
              variant="outline"
              className="border-emerald-500/40 bg-emerald-500/10 text-emerald-300 text-[10px] px-1.5 py-0 h-5"
              title={t('cdnPolicy.node.okAt', { ago: formatTimeAgo(status.at) })}
            >
              {t('cdnPolicy.node.ok')}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-dark-300 text-[10px] px-1.5 py-0 h-5">
              {t('cdnPolicy.node.noStatus')}
            </Badge>
          )}
          <Button variant="secondary" size="sm" className="h-6 px-2 text-[11px]" onClick={onShowIps}>
            <Eye className="w-3 h-3 mr-1" />
            {t('cdnPolicy.node.ips', { count: totalClients })}
          </Button>
        </div>
      </div>

      {locked ? (
        <div className="flex items-start gap-2 text-xs text-amber-300">
          <AlertTriangle className="w-4 h-4 flex-shrink-0 mt-0.5" />
          <p>{t('cdnPolicy.node.lockedHint', { version: node.agent.min_version })}</p>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-[11px] text-muted-foreground">
                <th className="w-7 pb-2"></th>
                <th className="pb-2">{t('cdnPolicy.table.inbound')}</th>
                <th className="pb-2">{t('cdnPolicy.table.mode')}</th>
                <th className="pb-2">{t('cdnPolicy.table.rate')}</th>
                <th className="pb-2">{t('cdnPolicy.table.clients')}</th>
              </tr>
            </thead>
            <tbody>
              {node.inbounds.map((inbound) => {
                const rule = rules[inbound.port]
                const on = !!rule
                const invalid = invalidKeys.has(`${node.node_uuid}:${inbound.port}`)
                return (
                  <tr key={inbound.port} className={cn('border-t border-[var(--glass-border)]/50', !on && 'opacity-45')}>
                    <td className="py-2.5 pr-1">
                      <Checkbox
                        checked={on}
                        disabled={!canEdit}
                        onCheckedChange={(v) => onToggle(inbound.port, v === true)}
                        aria-label={inbound.tag}
                      />
                    </td>
                    <td className="py-2.5 pr-2">
                      <span className="font-medium">{inbound.tag}</span>
                      <Badge variant="outline" className="ml-1.5 font-mono text-[10px] px-1 py-0 h-4 text-primary-300 border-primary-500/30">
                        :{inbound.port}
                      </Badge>
                    </td>
                    <td className="py-2.5 pr-2">
                      <div className="inline-flex rounded-md border border-[var(--glass-border)] p-0.5 bg-[var(--glass-bg)]">
                        {(['shape', 'drop'] as const).map((mode) => (
                          <button
                            key={mode}
                            type="button"
                            disabled={!on || !canEdit}
                            onClick={() => onRule(inbound.port, { action: mode })}
                            className={cn(
                              'px-2 py-0.5 rounded text-[11px] transition-colors',
                              rule?.action === mode
                                ? mode === 'drop'
                                  ? 'bg-red-600 text-white'
                                  : 'bg-primary-500 text-white'
                                : 'text-muted-foreground hover:text-white',
                            )}
                          >
                            {t(`cdnPolicy.mode.${mode}`)}
                          </button>
                        ))}
                      </div>
                    </td>
                    <td className="py-2.5 pr-2">
                      {rule?.action === 'drop' ? (
                        <span className="text-xs text-muted-foreground italic">{t('cdnPolicy.rate.dropNote')}</span>
                      ) : (
                        <div>
                          <div className="flex items-center gap-1.5">
                            <Input
                              type="number"
                              min={MIN_RATE}
                              max={MAX_RATE}
                              value={rule?.rate ?? ''}
                              disabled={!on || !canEdit}
                              onChange={(e) => onRule(inbound.port, { rate: e.target.value })}
                              className={cn(
                                'h-7 w-24 font-mono text-xs',
                                invalid && 'border-red-500 focus-visible:ring-red-500',
                              )}
                            />
                            <span className="text-[11px] text-muted-foreground">{t('cdnPolicy.rate.unit')}</span>
                            <span className="text-[11px] text-dark-300">
                              ({((Number(rule?.rate) || 0) / 1024).toFixed(1)} {t('cdnPolicy.rate.unitM')})
                            </span>
                          </div>
                          {on && canEdit && (
                            <div className="flex gap-1 mt-1">
                              {RATE_PRESETS.map((v) => (
                                <button
                                  key={v}
                                  type="button"
                                  onClick={() => onRule(inbound.port, { rate: String(v) })}
                                  className="text-[10px] px-1.5 py-0.5 rounded bg-dark-600 text-dark-200 hover:bg-dark-500 hover:text-white transition-colors"
                                >
                                  {v >= 1024 ? `${v / 1024}M` : v}
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5">
                      <Badge variant="secondary" className="text-[10px] font-mono">
                        {t('cdnPolicy.clientsBadge', { count: inbound.clients })}
                      </Badge>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

// ── Модалка Allowlist ноды ───────────────────────────────────────

function AllowlistDialog({ node, onClose }: { node: CdnNode; onClose: () => void }) {
  const { t } = useTranslation()
  const [filter, setFilter] = useState('')

  const { data, isLoading } = useQuery({
    queryKey: ['cdn-policy-ips', node.node_uuid],
    queryFn: () => cdnPolicyApi.nodeIps(node.node_uuid),
  })

  const q = filter.trim().toLowerCase()
  const rows = (data?.ips ?? []).filter((r) =>
    !q || r.ip.includes(q) || r.label?.includes(q) || r.inbound.toLowerCase().includes(q))

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-2xl max-h-[80vh] flex flex-col">
        <DialogHeader>
          <DialogTitle className="text-base">
            {t('cdnPolicy.ips.title', { name: node.name || node.node_uuid, count: data?.counts.non_mobile ?? 0 })}
          </DialogTitle>
          <DialogDescription className="sr-only">
            {t('cdnPolicy.ips.title', { name: '', count: 0 })}
          </DialogDescription>
        </DialogHeader>

        <div className="relative">
          <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-dark-300 pointer-events-none" />
          <Input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={t('cdnPolicy.ips.search')}
            className="h-8 pl-8 text-xs"
          />
        </div>

        <div className="flex-1 overflow-y-auto -mx-1 px-1">
          {isLoading ? (
            <Skeleton className="h-40 w-full" />
          ) : rows.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">{t('cdnPolicy.ips.empty')}</p>
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-[11px] text-muted-foreground border-b border-[var(--glass-border)]">
                  <th className="px-2 py-1.5">{t('cdnPolicy.ips.colIp')}</th>
                  <th className="px-2 py-1.5">{t('cdnPolicy.ips.colLabel')}</th>
                  <th className="px-2 py-1.5">{t('cdnPolicy.ips.colInbound')}</th>
                  <th className="px-2 py-1.5">{t('cdnPolicy.ips.colAction')}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r, i) => (
                  <tr key={`${r.ip}:${r.inbound}:${i}`} className="border-b border-[var(--glass-border)]/50">
                    <td className="px-2 py-1.5 font-mono text-xs">{r.ip}</td>
                    <td className="px-2 py-1.5 font-mono text-xs text-dark-300">{r.label || '—'}</td>
                    <td className="px-2 py-1.5 text-xs">{r.inbound}</td>
                    <td className="px-2 py-1.5">
                      {!r.in_allowlist ? (
                        <Badge variant="secondary" className="text-[10px]">
                          {t(`cdnPolicy.ips.class.${r.class}`)}
                        </Badge>
                      ) : r.action === 'drop' ? (
                        <Badge variant="outline" className="border-red-500/40 bg-red-500/10 text-red-300 text-[10px]">
                          {t('cdnPolicy.ips.actionDrop')}
                        </Badge>
                      ) : r.action === 'shape' ? (
                        <Badge variant="outline" className="border-primary-500/40 bg-primary-500/10 text-primary-300 text-[10px]">
                          {t('cdnPolicy.ips.actionShape', { rate: r.rate_kbit })}
                        </Badge>
                      ) : (
                        <Badge variant="secondary" className="text-[10px]">{t('cdnPolicy.ips.noRule')}</Badge>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <DialogFooter>
          <Button variant="secondary" onClick={onClose}>{t('common.close')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
