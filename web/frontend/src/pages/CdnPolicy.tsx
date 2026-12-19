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
import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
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
  ArrowUp, ArrowDown, ArrowUpDown,
} from '@/components/brand/icons'
import { cn } from '@/lib/utils'

const MIN_RATE = 64
const MAX_RATE = 1_000_000
const RATE_PRESETS = [64, 128, 256, 512, 1024, 2048, 5120]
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
  const [ipsInbound, setIpsInbound] = useState<string | null>(null)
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
            aria-label={t('cdnPolicy.syncNow')}
            disabled={!canEdit || sync.isPending}
            onClick={() => sync.mutate()}
            className="h-10 w-10 shrink-0 p-0 sm:h-9 sm:w-auto sm:px-3"
          >
            {sync.isPending
              ? <Loader2 className="w-4 h-4 sm:mr-2 animate-spin" />
              : <RefreshCw className="w-4 h-4 sm:mr-2" />}
            <span className="hidden sm:inline">{t('cdnPolicy.syncNow')}</span>
          </Button>
          <Button
            aria-label={t('cdnPolicy.save')}
            disabled={!canEdit || !dirty || invalidKeys.size > 0 || save.isPending}
            onClick={() => save.mutate()}
            className="h-10 w-10 shrink-0 p-0 sm:h-9 sm:w-auto sm:px-3"
          >
            {save.isPending
              ? <Loader2 className="w-4 h-4 sm:mr-2 animate-spin" />
              : <Save className="w-4 h-4 sm:mr-2" />}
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
              onShowIps={(inboundTag) => {
                setIpsNode(node)
                setIpsInbound(inboundTag ?? null)
              }}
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
        <AllowlistDialog
          node={ipsNode}
          inboundTag={ipsInbound}
          onClose={() => { setIpsNode(null); setIpsInbound(null) }}
        />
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
  onShowIps: (inboundTag?: string) => void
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
          <Button
            variant="secondary"
            size="sm"
            className="h-6 px-2 text-[11px]"
            onClick={() => onShowIps()}
            title={t('cdnPolicy.node.ipsCountHint')}
          >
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
        <>
        <div className="space-y-2 sm:hidden">
          {node.inbounds.map((inbound) => {
            const rule = rules[inbound.port]
            const on = !!rule
            const invalid = invalidKeys.has(`${node.node_uuid}:${inbound.port}`)
            return (
              <div key={inbound.port} className={cn('rounded-md border border-[var(--glass-border)] p-3 space-y-3', !on && 'bg-white/[0.015]')}>
                <div className="flex min-w-0 items-start gap-2.5">
                  <Checkbox
                    checked={on}
                    disabled={!canEdit}
                    onCheckedChange={(v) => onToggle(inbound.port, v === true)}
                    aria-label={inbound.tag}
                    className="mt-0.5 shrink-0 border-white/45 bg-dark-700 data-[state=unchecked]:border-dark-300 data-[state=unchecked]:bg-dark-700"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="break-words font-medium text-sm">{inbound.tag}</div>
                    <Badge variant="outline" className="mt-1 whitespace-nowrap font-mono text-[10px] px-1 py-0 h-4 text-primary-300 border-primary-500/30">
                      :{inbound.port}
                    </Badge>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={inbound.clients === 0}
                    className="h-7 shrink-0 px-1 text-[10px] font-mono text-primary-200 hover:text-white"
                    onClick={() => onShowIps(inbound.tag)}
                    title={t('cdnPolicy.table.clientsHint', { inbound: inbound.tag })}
                  >
                    {t('cdnPolicy.clientsBadge', { count: inbound.clients })}
                  </Button>
                </div>

                <div>
                  <div className="mb-1 text-[10px] text-dark-300">{t('cdnPolicy.table.mode')}</div>
                  <div className="flex rounded-md border border-[var(--glass-border)] bg-[var(--glass-bg)] p-0.5">
                    {(['shape', 'drop'] as const).map((mode) => (
                      <button
                        key={mode}
                        type="button"
                        disabled={!on || !canEdit}
                        onClick={() => onRule(inbound.port, { action: mode })}
                        className={cn(
                          'flex-1 whitespace-nowrap rounded px-2 py-1 text-xs transition-colors',
                          rule?.action === mode
                            ? mode === 'drop' ? 'bg-red-600 text-white' : 'bg-primary-500 text-white'
                            : 'text-muted-foreground hover:text-white',
                        )}
                      >
                        {t(`cdnPolicy.mode.${mode}`)}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <div className="mb-1 text-[10px] text-dark-300">{t('cdnPolicy.table.rate')}</div>
                  {rule?.action === 'drop' ? (
                    <p className="text-xs text-muted-foreground italic">{t('cdnPolicy.rate.dropNote')}</p>
                  ) : (
                    <>
                      <div className="flex min-w-0 items-center gap-1.5">
                        <Input
                          type="number"
                          min={MIN_RATE}
                          max={MAX_RATE}
                          value={rule?.rate ?? ''}
                          disabled={!on || !canEdit}
                          onChange={(e) => onRule(inbound.port, { rate: e.target.value })}
                          className={cn(
                            'h-8 w-24 shrink-0 font-mono text-sm',
                            invalid && 'border-red-500 focus-visible:ring-red-500',
                          )}
                        />
                        <span className="whitespace-nowrap text-xs text-muted-foreground">{t('cdnPolicy.rate.unit')}</span>
                        <span className="whitespace-nowrap text-[11px] text-dark-300">
                          ({((Number(rule?.rate) || 0) / 1024).toFixed(1)} {t('cdnPolicy.rate.unitM')})
                        </span>
                      </div>
                      {on && canEdit && (
                        <div className="mt-2 flex flex-wrap gap-1">
                          {RATE_PRESETS.map((v) => (
                            <button
                              key={v}
                              type="button"
                              onClick={() => onRule(inbound.port, { rate: String(v) })}
                              className="rounded bg-dark-600 px-2 py-1 text-[10px] text-dark-200 transition-colors hover:bg-dark-500 hover:text-white"
                            >
                              {v >= 1024 ? `${v / 1024}M` : v}
                            </button>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              </div>
            )
          })}
        </div>

        <div className="hidden overflow-x-auto sm:block">
          <table className="w-full table-fixed text-sm">
            <colgroup>
              <col style={{ width: '7%' }} />
              <col style={{ width: '25%' }} />
              <col style={{ width: '21%' }} />
              <col style={{ width: '31%' }} />
              <col style={{ width: '16%' }} />
            </colgroup>
            <thead>
              <tr className="text-left text-[11px] text-muted-foreground">
                <th className="w-7 px-2 pb-2"></th>
                <th className="px-2 pb-2">{t('cdnPolicy.table.inbound')}</th>
                <th className="pb-2">{t('cdnPolicy.table.mode')}</th>
                <th className="pb-2">{t('cdnPolicy.table.rate')}</th>
                <th className="pb-2 text-center">{t('cdnPolicy.table.clients')}</th>
              </tr>
            </thead>
            <tbody>
              {node.inbounds.map((inbound) => {
                const rule = rules[inbound.port]
                const on = !!rule
                const invalid = invalidKeys.has(`${node.node_uuid}:${inbound.port}`)
                return (
                  <tr key={inbound.port} className={cn('h-[76px] border-t border-[var(--glass-border)]/50', !on && 'bg-white/[0.015]')}>
                    <td className="px-2 py-2.5">
                      <Checkbox
                        checked={on}
                        disabled={!canEdit}
                        onCheckedChange={(v) => onToggle(inbound.port, v === true)}
                        aria-label={inbound.tag}
                        className="border-white/45 bg-dark-700 data-[state=unchecked]:border-dark-300 data-[state=unchecked]:bg-dark-700"
                      />
                    </td>
                    <td className="px-2 py-2.5 pr-2">
                      <span className="break-words font-medium">{inbound.tag}</span>
                      <Badge variant="outline" className="ml-1.5 whitespace-nowrap font-mono text-[10px] px-1 py-0 h-4 text-primary-300 border-primary-500/30">
                        :{inbound.port}
                      </Badge>
                    </td>
                    <td className="py-2.5 pr-2">
                      <div className="inline-flex min-w-0 rounded-md border border-[var(--glass-border)] bg-[var(--glass-bg)] p-0">
                        {(['shape', 'drop'] as const).map((mode) => (
                          <button
                            key={mode}
                            type="button"
                            disabled={!on || !canEdit}
                            onClick={() => onRule(inbound.port, { action: mode })}
                            className={cn(
                              'whitespace-nowrap rounded px-2 py-0.5 text-[11px] transition-colors',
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
                        <div className="flex h-[56px] min-w-0 items-center">
                          <span className="break-words text-xs text-muted-foreground italic">{t('cdnPolicy.rate.dropNote')}</span>
                        </div>
                      ) : (
                        <div className="flex h-[56px] min-w-0 flex-col justify-center">
                          <div className="flex min-w-0 items-center gap-1">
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
                            <div className="mt-1 flex gap-1">
                              {RATE_PRESETS.map((v) => (
                                <button
                                  key={v}
                                  type="button"
                                  onClick={() => onRule(inbound.port, { rate: String(v) })}
                                  className="rounded bg-dark-600 px-1.5 py-0.5 text-[10px] text-dark-200 transition-colors hover:bg-dark-500 hover:text-white"
                                >
                                  {v >= 1024 ? `${v / 1024}M` : v}
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 pr-2 text-center">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        disabled={inbound.clients === 0}
                        className="h-7 whitespace-nowrap px-1 text-[10px] font-mono text-primary-200 hover:text-white"
                        onClick={() => onShowIps(inbound.tag)}
                        title={t('cdnPolicy.table.clientsHint', { inbound: inbound.tag })}
                      >
                        {t('cdnPolicy.clientsBadge', { count: inbound.clients })}
                      </Button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        </>
      )}
    </Card>
  )
}

// ── Модалка Allowlist ноды ───────────────────────────────────────

function AllowlistDialog({
  node, inboundTag, onClose,
}: { node: CdnNode; inboundTag: string | null; onClose: () => void }) {
  const { t } = useTranslation()
  const canViewUsers = useHasPermission('users', 'view')
  const titleRef = useRef<HTMLHeadingElement>(null)
  const [filter, setFilter] = useState('')
  const [sortKey, setSortKey] = useState<'ip' | 'label' | 'inbound' | 'clients' | 'action'>('ip')
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('asc')

  const { data, isLoading } = useQuery({
    queryKey: ['cdn-policy-ips', node.node_uuid],
    queryFn: () => cdnPolicyApi.nodeIps(node.node_uuid),
  })

  const q = filter.trim().toLowerCase()
  const rows = (data?.ips ?? []).filter((r) =>
    (!inboundTag || r.inbound === inboundTag) && (
      !q || r.ip.includes(q) || r.label?.includes(q) || r.inbound.toLowerCase().includes(q) ||
      (r.clients ?? []).some((client) =>
        client.username?.toLowerCase().includes(q) || client.short_uuid?.toLowerCase().includes(q))
    ))
  const sortedRows = [...rows].sort((a, b) => {
    const value = (row: typeof a) => {
      if (sortKey === 'action') return row.in_allowlist
        ? `${row.action || 'none'} ${row.rate_kbit || 0}`
        : row.class
      if (sortKey === 'clients') {
        return (row.clients ?? []).map((client) => client.username || client.short_uuid || client.uuid).join(' ')
          || String(row.client_count ?? 0)
      }
      return row[sortKey] || ''
    }
    const comparison = value(a).localeCompare(value(b), undefined, { numeric: true, sensitivity: 'base' })
    return sortDirection === 'asc' ? comparison : -comparison
  })

  const changeSort = (key: typeof sortKey) => {
    if (sortKey === key) setSortDirection((direction) => direction === 'asc' ? 'desc' : 'asc')
    else {
      setSortKey(key)
      setSortDirection('asc')
    }
  }

  const sortIcon = (key: typeof sortKey) => sortKey !== key
    ? <ArrowUpDown className="w-3 h-3 opacity-50" />
    : sortDirection === 'asc'
      ? <ArrowUp className="w-3 h-3" />
      : <ArrowDown className="w-3 h-3" />

  const sortButton = (key: typeof sortKey, label: string) => (
    <button
      type="button"
      onClick={() => changeSort(key)}
      className={cn(
        'inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] border transition-colors',
        sortKey === key
          ? 'border-primary-500/40 bg-primary-500/10 text-primary-200'
          : 'border-[var(--glass-border)] text-muted-foreground hover:text-white',
      )}
      aria-pressed={sortKey === key}
    >
      {label}{sortIcon(key)}
    </button>
  )

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        onOpenAutoFocus={(event) => {
          event.preventDefault()
          titleRef.current?.focus()
        }}
        className="inset-0 h-[100dvh] max-h-[100dvh] w-full max-w-none rounded-none p-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))] sm:inset-auto sm:left-1/2 sm:top-1/2 sm:h-auto sm:max-h-[85dvh] sm:w-[calc(100%-2rem)] sm:max-w-2xl sm:-translate-x-1/2 sm:-translate-y-1/2 sm:rounded-lg sm:p-6"
      >
        <DialogHeader>
          <DialogTitle ref={titleRef} tabIndex={-1} className="text-base focus:outline-none">
            {inboundTag
              ? t('cdnPolicy.ips.inboundTitle', {
                name: node.name || node.node_uuid,
                inbound: inboundTag,
                count: rows.filter((row) => row.in_allowlist).length,
              })
              : t('cdnPolicy.ips.title', {
                name: node.name || node.node_uuid,
                count: rows.filter((row) => row.in_allowlist).length,
              })}
          </DialogTitle>
          <DialogDescription className="text-xs leading-relaxed">
            {t('cdnPolicy.ips.description')}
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

        {!isLoading && data && (
          <p className="text-[11px] text-dark-300">
            {t('cdnPolicy.ips.summary', {
              total: rows.length,
              nonMobile: rows.filter((row) => row.class === 'non_mobile').length,
              mobile: rows.filter((row) => row.class === 'mobile').length,
              unknown: rows.filter((row) => row.class === 'unknown').length,
            })}
          </p>
        )}

        <div className="flex flex-wrap gap-1.5 sm:hidden" aria-label={t('cdnPolicy.ips.sortBy')}>
          {sortButton('ip', t('cdnPolicy.ips.colIp'))}
          {sortButton('label', t('cdnPolicy.ips.colLabel'))}
          {sortButton('inbound', t('cdnPolicy.ips.colInbound'))}
          {sortButton('clients', t('cdnPolicy.ips.colClients'))}
          {sortButton('action', t('cdnPolicy.ips.colAction'))}
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden -mx-1 px-1">
          {isLoading ? (
            <Skeleton className="h-40 w-full" />
          ) : sortedRows.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">{t('cdnPolicy.ips.empty')}</p>
          ) : (
            <>
            <table className="hidden sm:table w-full table-fixed text-sm">
              <thead className="sticky top-0 z-10 bg-[var(--surface-dropdown)]">
                <tr className="text-left text-[11px] text-muted-foreground border-b border-[var(--glass-border)]">
                  {(['ip', 'label', 'inbound', 'clients', 'action'] as const).map((key) => (
                    <th
                      key={key}
                      className="px-2 py-1.5"
                      aria-sort={sortKey === key ? sortDirection === 'asc' ? 'ascending' : 'descending' : 'none'}
                    >
                      <button
                        type="button"
                        onClick={() => changeSort(key)}
                        className="inline-flex items-center gap-1 hover:text-white"
                      >
                        {t(`cdnPolicy.ips.col${key[0].toUpperCase()}${key.slice(1)}`)}
                        {sortIcon(key)}
                      </button>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sortedRows.map((r, i) => (
                  <tr key={`${r.ip}:${r.inbound}:${i}`} className="border-b border-[var(--glass-border)]/50">
                    <td className="break-all px-2 py-1.5 font-mono text-xs">{r.ip}</td>
                    <td className="break-all px-2 py-1.5 font-mono text-xs text-dark-300">{r.label || '—'}</td>
                    <td className="break-words px-2 py-1.5 text-xs">{r.inbound}</td>
                    <td className="break-words px-2 py-1.5 text-xs">
                      {(r.clients ?? []).length === 0 ? (
                        r.client_count ? (
                          <span className="text-dark-300">
                            {t('cdnPolicy.ips.clientCount', { count: r.client_count })}
                          </span>
                        ) : <span className="text-dark-300">—</span>
                      ) : (
                        <div className="flex flex-wrap gap-x-2 gap-y-1">
                          {(r.clients ?? []).map((client) => {
                            const label = client.username || client.short_uuid || client.uuid.slice(0, 8)
                            return canViewUsers ? (
                              <Link
                                key={client.uuid}
                                to={`/users/${client.uuid}`}
                                className="text-primary-300 hover:text-primary-100 hover:underline"
                                title={client.short_uuid || client.uuid}
                              >
                                {label}
                              </Link>
                            ) : (
                              <span key={client.uuid} title={client.short_uuid || client.uuid}>
                                {label}
                              </span>
                            )
                          })}
                        </div>
                      )}
                    </td>
                    <td className="px-2 py-1.5 text-right">
                      {!r.in_allowlist ? (
                        <Badge variant="secondary" className="whitespace-nowrap text-[9px] px-1.5">
                          {t(`cdnPolicy.ips.class.${r.class}`)}
                        </Badge>
                      ) : r.action === 'drop' ? (
                        <Badge variant="outline" className="whitespace-nowrap border-red-500/40 bg-red-500/10 text-red-300 text-[9px] px-1.5">
                          {t('cdnPolicy.ips.actionDrop')}
                        </Badge>
                      ) : r.action === 'shape' ? (
                        <Badge variant="outline" className="whitespace-nowrap border-primary-500/40 bg-primary-500/10 text-primary-300 text-[9px] px-1.5">
                          {t('cdnPolicy.ips.actionShape', { rate: r.rate_kbit })}
                        </Badge>
                      ) : (
                        <Badge variant="secondary" className="whitespace-nowrap text-[9px] px-1.5">{t('cdnPolicy.ips.noRule')}</Badge>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="space-y-2 sm:hidden">
              {sortedRows.map((r, i) => (
                <div key={`${r.ip}:${r.inbound}:${i}`} className="rounded-md border border-[var(--glass-border)] p-2.5 space-y-2">
                  <div className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 gap-y-1">
                    <span className="text-[10px] text-dark-300">{t('cdnPolicy.ips.colIp')}</span>
                    <span className="text-[10px] text-dark-300">{t('cdnPolicy.ips.colInbound')}</span>
                    <span className="min-w-0 break-all font-mono text-xs">{r.ip}</span>
                    <span className="max-w-32 break-words text-right text-xs">{r.inbound}</span>
                    <span className="text-[10px] text-dark-300">{t('cdnPolicy.ips.colLabel')}</span>
                    <span className="text-[10px] text-dark-300">{t('cdnPolicy.ips.colClients')}</span>
                    <span className="min-w-0 break-all font-mono text-[11px] text-dark-300">{r.label || '—'}</span>
                    <span className="min-w-0 break-words text-right text-xs">
                      {(r.clients ?? []).length === 0
                        ? r.client_count
                          ? t('cdnPolicy.ips.clientCount', { count: r.client_count })
                          : '—'
                        : (r.clients ?? []).map((client) => (
                        <span key={client.uuid} className="block">
                          {canViewUsers ? (
                            <Link to={`/users/${client.uuid}`} className="text-primary-300 hover:underline">
                              {client.username || client.short_uuid || client.uuid.slice(0, 8)}
                            </Link>
                          ) : (client.username || client.short_uuid || client.uuid.slice(0, 8))}
                        </span>
                      ))}
                    </span>
                    <span className="text-[10px] text-dark-300">{t('cdnPolicy.ips.colAction')}</span>
                    <span className="text-right">
                      {!r.in_allowlist ? (
                        <Badge variant="secondary" className="whitespace-nowrap text-[9px] px-1.5">
                          {t(`cdnPolicy.ips.class.${r.class}`)}
                        </Badge>
                      ) : r.action === 'drop' ? (
                        <Badge variant="outline" className="whitespace-nowrap border-red-500/40 bg-red-500/10 text-red-300 text-[9px] px-1.5">
                          {t('cdnPolicy.ips.actionDrop')}
                        </Badge>
                      ) : r.action === 'shape' ? (
                        <Badge variant="outline" className="whitespace-nowrap border-primary-500/40 bg-primary-500/10 text-primary-300 text-[9px] px-1.5">
                          {t('cdnPolicy.ips.actionShape', { rate: r.rate_kbit })}
                        </Badge>
                      ) : (
                        <Badge variant="secondary" className="whitespace-nowrap text-[9px] px-1.5">{t('cdnPolicy.ips.noRule')}</Badge>
                      )}
                    </span>
                  </div>
                </div>
              ))}
            </div>
            </>
          )}
        </div>

        <DialogFooter>
          <Button variant="secondary" onClick={onClose}>{t('common.close')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
