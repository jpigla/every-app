import { WORKSPACE_LOCK } from "./workspace-policy.mjs";
import { randomUUID } from "node:crypto";

const utcMonth = () => new Date().toISOString().slice(0,7);
const MAX_MICROS = 1_000_000_000_000;
const pricedProviders = new Set(["dataforseo", "treg", "openrouter"]);
export const providerReportsPrice = (id) => pricedProviders.has(id);
const finiteCost = (micro) => typeof micro === "number" && Number.isFinite(micro) && micro >= 0 &&
  micro <= MAX_MICROS ? Math.round(micro) : null;

export const readBudget = async (db, issuer, app) => {
  const { rows } = await db.query(`SELECT app_id,cap_micros::float8 AS cap,unlimited FROM workspace_provider_caps
    WHERE issuer=$1 AND app_id IN ('',$2)`, [issuer,app]);
  const own = app && rows.find(({ app_id }) => app_id === app);
  const fallback = rows.find(({ app_id }) => app_id === "");
  return { monthlyCostCapMicros: own?.cap ?? null, capUnlimited: Boolean(own?.unlimited),
    effectiveMonthlyCostCapMicros: own?.unlimited ? null : own?.cap ?? fallback?.cap ?? null,
    costCapSource: own?.unlimited ? null : own?.cap != null ? "app" : fallback ? "default" : null,
    defaultMonthlyCostCapMicros: fallback?.cap ?? null };
};

export async function writeBudget(db, issuer, app, { costUsd, unlimited }) {
  const off = unlimited === true && costUsd === undefined && Boolean(app);
  const clear = costUsd === null && unlimited === undefined;
  const cents = Math.round(costUsd * 100);
  if (!off && !clear && (unlimited !== undefined || typeof costUsd !== "number" ||
      !Number.isInteger(cents) || Math.abs(cents - costUsd * 100) > 1e-8 || cents < 1 || cents > 100_000_000)) return null;
  if (clear) await db.query("DELETE FROM workspace_provider_caps WHERE issuer=$1 AND app_id=$2", [issuer,app]);
  else await db.query(`INSERT INTO workspace_provider_caps VALUES ($1,$2,$3,$4)
    ON CONFLICT (issuer,app_id) DO UPDATE SET cap_micros=excluded.cap_micros,unlimited=excluded.unlimited`,
  [issuer,app,off ? null : cents * 10_000,off]);
  return readBudget(db,issuer,app);
}

export function usageStore(pool) {
  return {
    async report({ issuer }, month = utcMonth(), apps) {
      if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) return null;
      const { rows } = await pool.query(`SELECT app_id AS "appId",provider,
        sum(calls)::float8 AS calls,sum(unknown)::float8 AS "unpricedCalls",sum(cost_micros)::float8 AS "costMicros"
        FROM workspace_provider_usage WHERE issuer=$1 AND month=$2 GROUP BY app_id,provider ORDER BY app_id,provider`, [issuer,month]);
      const { rows: members } = await pool.query(`SELECT subject AS "userId",sum(calls)::float8 AS calls,
        sum(cost_micros)::float8 AS "costMicros" FROM workspace_provider_usage
        WHERE issuer=$1 AND month=$2 GROUP BY subject ORDER BY "costMicros" DESC,subject LIMIT 250`, [issuer,month]);
      const { rows: unresolved } = await pool.query(`
        SELECT app_id FROM workspace_provider_usage WHERE issuer=$1 AND month=$2 AND unknown>reconciled_unknown
        UNION SELECT app_id FROM workspace_provider_inflight WHERE issuer=$1 AND month=$2 AND expires_at<=now()`, [issuer,month]);
      const appRows = [];
      for (const appId of apps) {
        const cap = await readBudget(pool,issuer,appId);
        const costMicros = rows.filter((row) => row.appId === appId).reduce((sum,row) => sum + row.costMicros, 0);
        const needsReconciliation = unresolved.some((row) => row.app_id === appId);
        appRows.push({ appId, costMicros, ...cap, needsReconciliation, paused: cap.effectiveMonthlyCostCapMicros !== null &&
          (costMicros >= cap.effectiveMonthlyCostCapMicros || needsReconciliation) });
      }
      return { month, apps: appRows, providers: rows, members,
        defaultMonthlyCostCapMicros: (await readBudget(pool,issuer,"")).defaultMonthlyCostCapMicros };
    },
    async admit(issuer, app, provider, subject) {
      const db = await pool.connect();
      const month = utcMonth(), id = randomUUID();
      const priced = providerReportsPrice(provider);
      try {
        await db.query("BEGIN");
        await db.query("SELECT pg_advisory_xact_lock($1)", [WORKSPACE_LOCK]);
        const cap = (await readBudget(db,issuer,app)).effectiveMonthlyCostCapMicros;
        let denied;
        if (cap !== null) {
          const { rows: [totals] } = await db.query(`SELECT
            (SELECT coalesce(sum(cost_micros),0)::float8 FROM workspace_provider_usage WHERE issuer=$1 AND app_id=$2 AND month=$3) AS cost,
            EXISTS(SELECT 1 FROM workspace_provider_inflight WHERE issuer=$1 AND app_id=$2 AND month=$3 AND expires_at>now()) AS busy,
            (EXISTS(SELECT 1 FROM workspace_provider_inflight WHERE issuer=$1 AND app_id=$2 AND month=$3 AND expires_at<=now())
             OR EXISTS(SELECT 1 FROM workspace_provider_usage WHERE issuer=$1 AND app_id=$2 AND month=$3 AND unknown>reconciled_unknown)) AS uncertain`,
          [issuer,app,month]);
          if (totals.cost >= cap) {
            denied = "app_monthly_cap_exceeded";
            // The serial admission lock also deduplicates this audit event.
            const capKey = month + "/" + cap;
            await db.query(`INSERT INTO workspace_admin_audit (issuer,actor,event_type,target,app_id)
              SELECT $1,'gateway','cap.reached',$3,$2
              WHERE NOT EXISTS (SELECT 1 FROM workspace_admin_audit
                WHERE issuer=$1 AND event_type='cap.reached' AND app_id=$2 AND target=$3)`,
            [issuer,app,capKey]);
          } else if (totals.uncertain) denied = "app_usage_reconciliation_required";
          else if (priced && totals.busy) denied = "rate_limited";
        }
        if (!denied && priced) await db.query("INSERT INTO workspace_provider_inflight (id,issuer,app_id,month) VALUES ($1,$2,$3,$4)", [id,issuer,app,month]);
        await db.query("COMMIT");
        if (denied) return { denied };
        if (!priced) return {
          async record() {
            await pool.query(`INSERT INTO workspace_provider_usage (issuer,app_id,month,provider,subject,calls,unknown,cost_micros)
              VALUES ($1,$2,$3,$4,$5,1,0,0)
              ON CONFLICT (issuer,app_id,month,provider,subject) DO UPDATE SET calls=workspace_provider_usage.calls+1`,
            [issuer,app,month,provider,subject ?? ""]);
          },
        };
        return {
          async discard() {
            await pool.query("DELETE FROM workspace_provider_inflight WHERE id=$1", [id]);
          },
          async finish(cost) {
            const price = finiteCost(cost);
            // Deleting the reservation makes duplicate settlement a no-op.
            await pool.query(`WITH receipt AS (
              DELETE FROM workspace_provider_inflight WHERE id=$1 RETURNING issuer,app_id,month
            ) INSERT INTO workspace_provider_usage (issuer,app_id,month,provider,subject,calls,unknown,cost_micros)
            SELECT issuer,app_id,month,$2,$3,1,
              ($4::bigint IS NULL)::int,coalesce($4,0) FROM receipt
            ON CONFLICT (issuer,app_id,month,provider,subject) DO UPDATE SET
              calls=workspace_provider_usage.calls+1,unknown=workspace_provider_usage.unknown+excluded.unknown,
              cost_micros=workspace_provider_usage.cost_micros+excluded.cost_micros`,
            [id,provider,subject ?? "",price]);
          },
        };
      } catch (error) {
        await db.query("ROLLBACK");
        throw error;
      } finally { db.release(); }
    },
  };
}

const BUFFER_LIMIT = 64 * 1024;
export function providerCost(provider, contentType, header) {
  const knownHeader = provider === "treg" && /^\d{1,13}$/.test(header ?? "") ? finiteCost(Number(header)) : null;
  const stream = /^text\/event-stream/i.test(contentType);
  const decoder = new TextDecoder();
  let text = "", size = 0, cost = knownHeader, skipLine = false;
  function consumeLine(line) {
    if (!line.startsWith("data:")) return;
    try {
      const event = JSON.parse(line.slice(5));
      const price = finiteCost(event?.usage?.cost * 1_000_000);
      if (price !== null && typeof event?.usage?.cost === "number") cost = price;
    } catch { /* malformed or final marker */ }
  }
  return {
    chunk(chunk) {
      if (knownHeader !== null) return;
      if (stream) {
        for (let offset = 0; offset < chunk.byteLength; offset += BUFFER_LIMIT) {
          const lines = decoder.decode(chunk.subarray(offset, offset + BUFFER_LIMIT), { stream: true }).split("\n");
          for (let index = 0; index < lines.length; index++) {
            if (!skipLine && text.length + lines[index].length <= BUFFER_LIMIT) text += lines[index];
            else { skipLine = true; text = ""; }
            if (index < lines.length - 1) {
              if (!skipLine) consumeLine(text);
              text = "";
              skipLine = false;
            }
          }
        }
      } else if (size < BUFFER_LIMIT) {
        text += decoder.decode(chunk.subarray(0, BUFFER_LIMIT - size), { stream: true });
        size += chunk.byteLength;
      }
    },
    end() {
      if (knownHeader !== null) return knownHeader;
      if (stream) { if (!skipLine) consumeLine(text); return cost; }
      // DataForSEO places cost at envelope level before large task results.
      // Tokenize top-level keys, skipping nested objects and escaped strings.
      if (provider === "dataforseo" && size >= BUFFER_LIMIT) {
        let depth = 0, previous = "";
        for (const m of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]:,]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?=\s*[,}])/g)) {
          const token = m[0];
          if (depth === 1 && previous === '"cost"' && token === ":") {
            const match = /^\s*(\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\s*[,}]/.exec(text.slice(m.index + 1));
            return match ? finiteCost(Number(match[1]) * 1_000_000) : null;
          }
          if (token === "{" || token === "[") depth++;
          if (token === "}" || token === "]") depth--;
          previous = token;
        }
      }
      try {
        const body = JSON.parse(text);
        const dollars = provider === "openrouter" ? body?.usage?.cost : body?.cost;
        return typeof dollars === "number" ? finiteCost(dollars * 1_000_000) : null;
      } catch { return null; }
    },
  };
}
