import React from 'react';

export function Comment({ html }: { html: string }) {
  return (
    <article>
      <div dangerouslySetInnerHTML={{ __html: html }} />
    </article>
  );
}
