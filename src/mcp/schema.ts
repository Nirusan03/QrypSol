interface StringSchema {
  type: 'string';
  description: string;
  minLength?: number;
  enum?: readonly string[];
  default?: string;
}
interface IntegerSchema {
  type: 'integer';
  description: string;
  minimum: number;
  maximum: number;
  default?: number;
}

interface BooleanSchema {
  type: 'boolean';
  description: string;
  default?: boolean;
}

/** The part of JSON Schema that the tools use for their arguments. */
export interface InputSchema {
  type: 'object';
  properties: Readonly<Record<string, StringSchema | IntegerSchema | BooleanSchema>>;
  required: readonly string[];
  additionalProperties: false;
}

/** Says what is wrong with the arguments, in words a model can act on. */
export function checkArguments({ properties, required }: InputSchema, args: Readonly<Record<string, unknown>>): string[] {
  const problems = required.filter((name) => args[name] === undefined).map((name) => `"${name}" is missing`);
  for (const [name, value] of Object.entries(args)) {
    const schema = Object.hasOwn(properties, name) ? properties[name] : undefined;
    if (!schema) problems.push(`there is no argument "${name}". Use ${Object.keys(properties).join(', ')}`);
    else if (value === undefined) continue;
    else if (schema.type === 'integer') {
      if (!Number.isInteger(value) || (value as number) < schema.minimum || (value as number) > schema.maximum) problems.push(`"${name}" must be a whole number from ${schema.minimum} to ${schema.maximum}`);
    } else if (schema.type === 'boolean') {
      if (typeof value !== 'boolean') problems.push(`"${name}" must be true or false`);
    } else if (typeof value !== 'string' || value.length < (schema.minLength ?? 0)) problems.push(`"${name}" must be a ${schema.minLength ? 'non-empty ' : ''}string`);
    else if (schema.enum && !schema.enum.includes(value)) problems.push(`"${name}" must be one of ${schema.enum.join(', ')}`);
  }
  return problems;
}
