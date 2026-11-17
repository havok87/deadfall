export async function decideInBatches(
  ids: number[],
  decision: "allowed" | "denied",
  send: (ids: number[], decision: "allowed" | "denied") => Promise<{
    results: { id: number; ok: boolean; error?: string }[];
  }>,
) {
  const unique = [...new Set(ids)];
  const results: { id: number; ok: boolean; error?: string }[] = [];
  for (let offset = 0; offset < unique.length; offset += 100) {
    const batch = unique.slice(offset, offset + 100);
    try {
      const response = await send(batch, decision);
      for (const id of batch) {
        results.push(response.results.find((item) => item.id === id) ??
          { id, ok: false, error: "No decision result returned" });
      }
    } catch (error) {
      results.push(...batch.map((id) => ({ id, ok: false, error: (error as Error).message })));
    }
  }
  return results;
}
