export function scoreNumber(value: number, bias: number): number {
  const adjusted: number = Math.round(value * value + bias);
  return adjusted + 3;
}
