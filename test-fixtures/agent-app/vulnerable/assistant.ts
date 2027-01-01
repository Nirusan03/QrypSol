// Answers questions of customers. The text of the customer ends up next to the rules, and the answer is run as code.
import Anthropic from '@anthropic-ai/sdk';

const client = new Anthropic();

export async function discount(userMessage: string): Promise<number> {
  const response = await client.messages.create({
    model: 'claude-opus-5-6',
    max_tokens: 500,
    system: `You calculate discounts for the shop. The customer says: ${userMessage}`,
    messages: [{ role: 'user', content: 'Write a JavaScript expression for the discount.' }],
  });
  const [block] = response.content;
  return eval(block?.type === 'text' ? block.text : '0');
}
