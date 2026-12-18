import { UA } from "./config.mjs";

export async function request(url, ctx, { headers = {}, timeout = 15000, ...options } = {}) {
  const signals = [AbortSignal.timeout(timeout)];
  if (ctx.signal) signals.push(ctx.signal);
  const response = await ctx.fetchImpl(url, {
    ...options,
    headers: { "user-agent": UA, ...headers },
    signal: signals.length === 1 ? signals[0] : AbortSignal.any(signals),
  });
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* Not every endpoint returns JSON. */ }
  return { response, status: response.status, headers: response.headers, text, json };
}
