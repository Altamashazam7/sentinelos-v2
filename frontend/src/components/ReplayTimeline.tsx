import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, api, buildWsReplayUrl, getErrorMessage } from '../api/client';
import {
  formatDateTime,
  formatDeltaMs,
  statusBadgeClass,
  statusLabel,
} from '../lib/format';
import type {
  IncidentDetail,
  IncidentStatus,
  TimelineEventOut,
  WsReplayFrame,
  WsTicketResponse,
} from '../types';

export type StreamPhase =
  | 'connecting'
  | 'live'
  | 'reconnecting'
  | 'completed'
  | 'blocked'
  | 'unavailable';

const PHASE_LABEL: Record<StreamPhase, string> = {
  connecting: 'CONNECTING',
  live: 'LIVE',
  reconnecting: 'RECONNECTING',
  completed: 'COMPLETED',
  blocked: 'BLOCKED',
  unavailable: 'UNAVAILABLE',
};

const PHASE_CLASS: Record<StreamPhase, string> = {
  connecting: 'border-slate-600/60 bg-slate-800/60 text-slate-200',
  live: 'border-sky-400/40 bg-sky-500/15 text-sky-200',
  reconnecting: 'border-amber-400/40 bg-amber-500/15 text-amber-200',
  completed: 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200',
  blocked: 'border-rose-400/40 bg-rose-500/15 text-rose-200',
  unavailable: 'border-rose-400/40 bg-rose-500/15 text-rose-200',
};

function eventMarkerClass(eventType: TimelineEventOut['event_type']): string {
  switch (eventType) {
    case 'error':
      return 'border-rose-200/70 bg-rose-400';
    case 'warning':
      return 'border-amber-200/70 bg-amber-300';
    case 'approval':
      return 'border-emerald-200/70 bg-emerald-300';
    case 'stage_result':
      return 'border-sky-200/70 bg-sky-300';
    default:
      return 'border-slate-500 bg-slate-500';
  }
}

function sortEvents(events: TimelineEventOut[]): TimelineEventOut[] {
  return [...events].sort((left, right) => {
    const leftTime = Date.parse(left.created_at);
    const rightTime = Date.parse(right.created_at);
    const safeLeft = Number.isNaN(leftTime) ? 0 : leftTime;
    const safeRight = Number.isNaN(rightTime) ? 0 : rightTime;
    if (safeLeft !== safeRight) {
      return safeLeft - safeRight;
    }
    return left.id.localeCompare(right.id);
  });
}

function mergeEvents(
  existing: TimelineEventOut[],
  incoming: TimelineEventOut[],
): TimelineEventOut[] {
  const byId = new Map<string, TimelineEventOut>();
  for (const event of existing) {
    byId.set(event.id, event);
  }
  for (const event of incoming) {
    byId.set(event.id, event);
  }
  return sortEvents([...byId.values()]);
}

function eventTypeClass(eventType: TimelineEventOut['event_type']): string {
  switch (eventType) {
    case 'error':
      return 'border-rose-400/40 bg-rose-500/15 text-rose-200';
    case 'warning':
      return 'border-amber-400/40 bg-amber-500/15 text-amber-200';
    case 'approval':
      return 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200';
    case 'stage_result':
      return 'border-sky-400/40 bg-sky-500/15 text-sky-200';
    default:
      return 'border-slate-500/40 bg-slate-500/15 text-slate-200';
  }
}

interface ReplayTimelineProps {
  incidentId: string;
  initialEvents: TimelineEventOut[];
  incidentStatus: IncidentStatus;
  incidentCreatedAt: string;
  onDetail: (detail: IncidentDetail) => void;
}

export function ReplayTimeline({
  incidentId,
  initialEvents,
  incidentStatus,
  incidentCreatedAt,
  onDetail,
}: ReplayTimelineProps) {
  const [events, setEvents] = useState<TimelineEventOut[]>(() => sortEvents(initialEvents));
  const [phase, setPhase] = useState<StreamPhase>('connecting');
  const [statusNote, setStatusNote] = useState('Requesting a single-use 30s WebSocket ticket…');
  const [fallbackActive, setFallbackActive] = useState(false);
  const [sessionNonce, setSessionNonce] = useState(0);
  const onDetailRef = useRef(onDetail);

  useEffect(() => {
    onDetailRef.current = onDetail;
  }, [onDetail]);

  useEffect(() => {
    setEvents((previous) => mergeEvents(previous, initialEvents));
  }, [initialEvents]);

  const reconnect = useCallback(() => {
    setSessionNonce((value) => value + 1);
  }, []);

  useEffect(() => {
    let disposed = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let pollTimer: number | null = null;
    let pollInFlight = false;
    let attempt = 0;
    let streamDone = false;
    let live = false;

    const appendEvents = (incoming: TimelineEventOut[]) => {
      if (disposed || incoming.length === 0) {
        return;
      }
      setEvents((previous) => mergeEvents(previous, incoming));
    };

    const syncDetail = async () => {
      try {
        const detail = await api.getIncident(incidentId);
        if (disposed) {
          return;
        }
        appendEvents(detail.timeline);
        onDetailRef.current(detail);
      } catch {
        // REST sync is best effort; the timeline remains usable with last known events.
      }
    };

    const pollOnce = async () => {
      if (disposed || pollInFlight || live) {
        return;
      }
      pollInFlight = true;
      try {
        const detail = await api.getIncident(incidentId);
        if (disposed) {
          return;
        }
        appendEvents(detail.timeline);
        onDetailRef.current(detail);
        if (detail.status === 'blocked' || detail.status === 'failed') {
          setPhase((current) => (current === 'live' ? current : 'blocked'));
          setStatusNote(
            `Incident is ${detail.status.toUpperCase()} — continuing REST polling for persisted events.`,
          );
        }
      } catch (error) {
        if (!disposed) {
          setStatusNote(`REST polling failed: ${getErrorMessage(error)}`);
        }
      } finally {
        pollInFlight = false;
      }
    };

    const startPolling = () => {
      if (disposed || pollTimer !== null) {
        return;
      }
      setFallbackActive(true);
      void pollOnce();
      pollTimer = window.setInterval(() => {
        if (document.visibilityState === 'visible') {
          void pollOnce();
        }
      }, 5000);
    };

    const stopPolling = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
      if (!disposed) {
        setFallbackActive(false);
      }
    };

    const scheduleReconnect = (reason: string) => {
      if (disposed || streamDone || reconnectTimer !== null) {
        return;
      }
      attempt += 1;
      const delayMs = Math.min(15000, 1000 * 2 ** Math.min(attempt - 1, 4));
      setPhase((current) => {
        if (current === 'completed' || current === 'blocked' || current === 'unavailable') {
          return current;
        }
        return 'reconnecting';
      });
      setStatusNote(`${reason} Retrying with a fresh ticket in ${Math.round(delayMs / 1000)}s…`);
      startPolling();
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        void connect();
      }, delayMs);
    };

    const connect = async () => {
      if (disposed || streamDone) {
        return;
      }
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      setPhase((current) => {
        if (current === 'unavailable' || current === 'blocked') {
          return current;
        }
        return attempt > 0 ? 'reconnecting' : 'connecting';
      });

      let ticket: WsTicketResponse;
      try {
        ticket = await api.createWsTicket(incidentId);
      } catch (error) {
        if (disposed) {
          return;
        }
        const unavailable = error instanceof ApiError ? error.isUnavailable : true;
        setPhase(unavailable ? 'unavailable' : 'reconnecting');
        setStatusNote(
          unavailable
            ? `WebSocket ticket unavailable: ${getErrorMessage(error)} — REST polling fallback is active.`
            : `Could not request WebSocket ticket: ${getErrorMessage(error)}`,
        );
        scheduleReconnect('Ticket request failed.');
        return;
      }
      if (disposed || streamDone) {
        return;
      }

      let wsUrl: string;
      try {
        wsUrl = buildWsReplayUrl(ticket.ticket);
      } catch (error) {
        setPhase('unavailable');
        setStatusNote(`Could not build WebSocket URL: ${getErrorMessage(error)}`);
        scheduleReconnect('WebSocket URL error.');
        return;
      }

      try {
        socket = new WebSocket(wsUrl);
      } catch (error) {
        setPhase('unavailable');
        setStatusNote(`WebSocket unavailable: ${getErrorMessage(error)} — REST polling fallback is active.`);
        scheduleReconnect('WebSocket connection failed.');
        return;
      }

      socket.onopen = () => {
        if (disposed) {
          socket?.close(1000);
          return;
        }
        attempt = 0;
        live = true;
        stopPolling();
        setPhase('live');
        setStatusNote('Live replay connected using a single-use ticket.');
      };

      socket.onmessage = (messageEvent) => {
        if (disposed) {
          return;
        }
        let frame: WsReplayFrame;
        try {
          frame = JSON.parse(String(messageEvent.data)) as WsReplayFrame;
        } catch {
          return;
        }
        if (!frame || typeof frame !== 'object' || !('type' in frame)) {
          return;
        }

        if (frame.type === 'timeline_event') {
          appendEvents([frame.event]);
          setPhase('live');
        } else if (frame.type === 'stream_end') {
          streamDone = true;
          live = false;
          stopPolling();
          const blocked = frame.status === 'blocked' || frame.status === 'failed';
          setPhase(blocked ? 'blocked' : 'completed');
          setStatusNote(
            blocked
              ? `Replay ended — incident status is ${statusLabel(frame.status)}.`
              : `Replay complete — ${frame.event_count} persisted event${frame.event_count === 1 ? '' : 's'}.`,
          );
          socket?.close(1000, 'stream complete');
          void syncDetail();
        } else if (frame.type === 'error') {
          const isUnavailable =
            frame.code === 'invalid_ticket' ||
            frame.code === 'incident_not_found' ||
            frame.message.toLowerCase().includes('unavailable');
          setPhase(isUnavailable ? 'unavailable' : 'blocked');
          setStatusNote(`Stream error (${frame.code}): ${frame.message}`);
          scheduleReconnect('Stream rejected by server.');
        }
      };

      socket.onerror = () => {
        if (!disposed && !streamDone) {
          setStatusNote('WebSocket error — reconnecting with a fresh single-use ticket.');
        }
      };

      socket.onclose = () => {
        socket = null;
        live = false;
        if (disposed || streamDone) {
          return;
        }
        scheduleReconnect('WebSocket connection closed.');
      };
    };

    setPhase('connecting');
    setStatusNote('Requesting a single-use 30s WebSocket ticket…');
    void connect();

    return () => {
      disposed = true;
      live = false;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
      }
      if (socket) {
        socket.onopen = null;
        socket.onmessage = null;
        socket.onerror = null;
        socket.onclose = null;
        socket.close(1000);
      }
    };
  }, [incidentId, sessionNonce]);

  return (
    <section className="panel" aria-label="Replay timeline">
      <div className="panel-header">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="panel-title">Live Attributed Timeline</h2>
            <span
              className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${PHASE_CLASS[phase]}`}
            >
              {PHASE_LABEL[phase]}
            </span>
            <span className="inline-flex rounded-md border border-slate-700/80 bg-slate-900/60 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-300">
              {events.length} event{events.length === 1 ? '' : 's'}
            </span>
            {fallbackActive ? (
              <span className="inline-flex rounded-md border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-200">
                REST polling fallback
              </span>
            ) : null}
          </div>
          <p className="mt-1 text-xs text-slate-400" role="status">
            {statusNote}
          </p>
        </div>
        <button type="button" className="btn btn-ghost text-xs" onClick={reconnect}>
          Reconnect stream
        </button>
      </div>

      <div className="p-4 sm:p-5">
        <div className="mb-4 flex flex-wrap items-center gap-2 font-mono text-[10px] text-slate-500">
          <span className="uppercase tracking-[0.14em]">Current incident status:</span>
          <span
            className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-semibold ${statusBadgeClass(incidentStatus)}`}
          >
            {statusLabel(incidentStatus)}
          </span>
          <span className="text-slate-700">·</span>
          <span>
            Ticket auth only (<code className="font-mono">?ticket=…</code>); raw tokens are never
            placed in the WebSocket URL.
          </span>
        </div>

        {phase === 'completed' ? (
          <div className="mb-4 rounded-lg border border-emerald-500/30 bg-emerald-950/25 px-4 py-3 text-sm text-emerald-200 shadow-glow-emerald">
            <span className="font-mono text-[11px] font-semibold tracking-wider">COMPLETED</span> —
            persisted timeline replay finished with a clean stream end.
          </div>
        ) : null}
        {phase === 'blocked' ? (
          <div className="mb-4 rounded-lg border border-rose-500/30 bg-rose-950/25 px-4 py-3 text-sm text-rose-200 shadow-glow-rose">
            <span className="font-mono text-[11px] font-semibold tracking-wider">BLOCKED</span> —
            this incident stopped in a blocked or failed state; the timeline shows persisted
            diagnostic evidence.
          </div>
        ) : null}
        {phase === 'unavailable' ? (
          <div className="mb-4 rounded-lg border border-rose-500/30 bg-rose-950/25 px-4 py-3 text-sm text-rose-200">
            <span className="font-mono text-[11px] font-semibold tracking-wider">UNAVAILABLE</span> —
            live WebSocket replay or ticket issuance is unavailable right now; REST polling keeps
            persisted events fresh.
          </div>
        ) : null}

        {events.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-700 px-4 py-8 text-center text-sm text-slate-400">
            No timeline events persisted yet.
          </p>
        ) : (
          <ol className="relative space-y-3 border-l border-slate-800/90 pl-5">
            {events.map((event, index) => {
              const previous = index > 0 ? events[index - 1] : null;
              const baseIso = previous?.created_at ?? incidentCreatedAt;
              const baseMs = Date.parse(baseIso);
              const eventMs = Date.parse(event.created_at);
              const deltaMs =
                Number.isNaN(baseMs) || Number.isNaN(eventMs) ? null : eventMs - baseMs;
              const deltaText = deltaMs === null ? '—' : `+${formatDeltaMs(deltaMs)}`;
              return (
                <li key={event.id} className="relative">
                  <span
                    className={`absolute -left-[1.68rem] top-3.5 h-2.5 w-2.5 rounded-full border ${eventMarkerClass(event.event_type)}`}
                    aria-hidden="true"
                  />
                  <div className="rounded-xl border border-slate-800/80 bg-ink-950/55 px-4 py-3 shadow-hairline">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md border border-slate-700/80 bg-slate-900/70 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-200">
                        {event.stage}
                      </span>
                      <span
                        className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide ${eventTypeClass(event.event_type)}`}
                      >
                        {event.event_type.replace(/_/g, ' ')}
                      </span>
                      <span
                        className="rounded-md border border-slate-800 bg-slate-950/60 px-2 py-0.5 font-mono text-[10px] text-slate-400"
                        title={
                          index === 0
                            ? 'Elapsed time since the incident was created'
                            : 'Elapsed time since the previous persisted event'
                        }
                      >
                        Δ {deltaText}
                      </span>
                      <span className="ml-auto font-mono text-[10px] text-slate-500">
                        <span className="text-slate-400">{event.actor}</span> ·{' '}
                        <span title={formatDateTime(event.created_at)}>
                          {formatDateTime(event.created_at)}
                        </span>
                      </span>
                    </div>
                    <p className="mt-2 break-words text-sm text-slate-100">{event.message}</p>
                    {event.payload_json && Object.keys(event.payload_json).length > 0 ? (
                      <details className="mt-2">
                        <summary className="cursor-pointer font-mono text-[10px] uppercase tracking-[0.12em] text-slate-500 hover:text-slate-200">
                          Event payload
                        </summary>
                        <pre className="mt-2 max-h-64 overflow-auto rounded-md border border-slate-800 bg-black/50 p-3 font-mono text-[11px] leading-5 text-slate-300">
                          {JSON.stringify(event.payload_json, null, 2)}
                        </pre>
                      </details>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </div>
    </section>
  );
}
