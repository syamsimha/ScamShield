export function validateScamReportInput(targetValue: string, description: string): string | null {
  const cleanTarget = targetValue.trim();
  const cleanDesc = description.trim();
  if (cleanTarget.length < 4) {
    return 'Enter at least 4 characters for the suspicious URL or scam message.';
  }
  if (cleanTarget.length > 2000) {
    return 'Target text must not exceed 2000 characters.';
  }
  if (cleanDesc.length < 5) {
    return 'Provide a brief description (at least 5 characters) explaining why it is suspicious.';
  }
  if (cleanDesc.length > 1000) {
    return 'Description must not exceed 1000 characters.';
  }
  return null;
}

export function countQuizAnswers(
  questionIds: string[],
  selections: Record<string, number>,
): number {
  let count = 0;
  for (const qid of questionIds) {
    const val = selections[qid];
    if (typeof val === 'number' && val >= 0 && val <= 3) {
      count += 1;
    }
  }
  return count;
}

export function formatRefreshCadenceLabel(intervalSeconds: number): string {
  if (intervalSeconds >= 3600) {
    const hours = Math.round((intervalSeconds / 3600) * 10) / 10;
    return `Every ${hours}h`;
  }
  return `Every ${Math.max(1, Math.round(intervalSeconds / 60))}m`;
}
