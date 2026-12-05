import client from './client'

export type CdnAction = 'shape' | 'drop'

export interface CdnInboundState {
  tag: string
  port: number
  action: CdnAction | null
  rate_kbit: number | null
  enabled: boolean
  clients: number
}

export interface CdnNodeStatus {
  active: boolean
  rules: number
  clients: number
  unchanged: boolean
  error: string | null
  drop_error: string | null
  at: string
  /** max(down_last − now) по картам агента, сек; появится в агенте позже (§13.5 ТЗ) */
  queue_lag_s?: number | null
}

export interface CdnNode {
  node_uuid: string
  name: string | null
  address: string | null
  agent: {
    connected: boolean
    version: string | null
    supported: boolean
    min_version: string
  }
  status: CdnNodeStatus | null
  inbounds: CdnInboundState[]
}

export interface CdnPolicyEntry {
  node_uuid: string
  inbounds: { tag: string; port: number; action: CdnAction; rate_kbit: number }[]
}

export interface CdnPolicySettings {
  enabled: boolean
  policy: CdnPolicyEntry[]
  retired_nodes: string[]
}

export interface CdnKpi {
  enabled: boolean
  rules_shape: number
  rules_drop: number
  allowlist_ips: number
  retired_nodes: number
}

export interface CdnPolicyState {
  settings: CdnPolicySettings
  nodes: CdnNode[]
  kpi: CdnKpi
}

export interface CdnIpRow {
  ip: string
  label: string | null
  inbound: string
  class: 'mobile' | 'non_mobile' | 'unknown'
  in_allowlist: boolean
  action: CdnAction | null
  rate_kbit: number | null
  clients?: CdnIpClient[]
  client_count?: number
}

export interface CdnIpClient {
  uuid: string
  username: string | null
  short_uuid: string | null
}

export interface CdnNodeIps {
  node_uuid: string
  ips: CdnIpRow[]
  counts: { mobile: number; non_mobile: number; unknown: number }
}

const enc = encodeURIComponent

export const cdnPolicyApi = {
  async state(): Promise<CdnPolicyState> {
    const { data } = await client.get('/cdn-policy')
    return data
  },
  async save(settings: { enabled: boolean; policy: CdnPolicyEntry[] }): Promise<CdnPolicySettings> {
    const { data } = await client.put('/cdn-policy', settings)
    return data.settings
  },
  async sync(): Promise<Record<string, number>> {
    const { data } = await client.post('/cdn-policy/sync')
    return data.stats
  },
  async nodeIps(nodeUuid: string): Promise<CdnNodeIps> {
    const { data } = await client.get(`/cdn-policy/nodes/${enc(nodeUuid)}/ips`)
    return data
  },
}
