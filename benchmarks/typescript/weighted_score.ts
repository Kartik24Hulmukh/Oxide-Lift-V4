export function weightedScore(value: number, weight: number): number {
  const scaled: number = value * weight;
  return scaled + 5;
}
