export function scoreNumber(value: number, bias: number): number {
  const adjusted: number = value * value + bias;
  return adjusted + 3;
}
