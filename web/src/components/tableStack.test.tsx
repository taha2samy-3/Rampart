import { render, screen, within } from '@testing-library/react';
import { axe } from 'vitest-axe';
import { describe, expect, it } from 'vitest';
import { Table, TBody, Td, Th, THead, Tr } from '@/components';

function List({ rows, wide = true, stack = true, role }: { rows: string[]; wide?: boolean; stack?: boolean; role?: string }) {
  return (
    <Table stack={stack} role={role} aria-label="Things">
      <THead>
        <tr>
          <Th>Name</Th>
          {wide && <Th>Owner</Th>}
          <Th>Runs</Th>
          <Th><span className="sr-only">Remove</span></Th>
        </tr>
      </THead>
      <TBody>
        {rows.map((r) => (
          <Tr key={r}><Td>{r}</Td>{wide && <Td>somebody</Td>}<Td>4</Td><Td><button type="button">Remove</button></Td></Tr>
        ))}
      </TBody>
    </Table>
  );
}
const labels = (name: string) => Array.from(screen.getByText(name).closest('tr')!.cells, (c) => c.getAttribute('data-label'));

describe('a table that stacks on a phone', () => {
  it('gives every value the heading of its column, but not the first one nor one under a heading for screen readers', async () => {
    const { container } = render(<List rows={['a', 'b']} />);
    expect(labels('a')).toEqual([null, 'Owner', 'Runs', null]);
    expect(labels('b')).toEqual([null, 'Owner', 'Runs', null]);
    expect(await axe(container)).toHaveNoViolations();
  });

  it('follows the rows and the columns when they change', () => {
    const { rerender } = render(<List rows={['a']} />);
    rerender(<List rows={['a', 'later']} />);
    expect(labels('later')).toEqual([null, 'Owner', 'Runs', null]);
    rerender(<List rows={['a', 'later']} wide={false} />);
    expect(labels('a')).toEqual([null, 'Runs', null]);
  });

  it('stays a table for a screen reader when it is laid out as blocks', () => {
    render(<List rows={['a']} />);
    const table = screen.getByRole('table', { name: 'Things' });
    expect(table).toHaveAttribute('role', 'table');
    expect(within(table).getAllByRole('cell').every((c) => c.getAttribute('role') === 'cell')).toBe(true);
  });

  it('keeps the role of a grid', () => {
    render(<List rows={['a']} role="grid" />);
    expect(within(screen.getByRole('grid', { name: 'Things' })).getAllByRole('gridcell')).toHaveLength(4);
  });

  it('leaves a table that does not stack as it is', () => {
    render(<List rows={['a']} stack={false} />);
    expect(labels('a')).toEqual([null, null, null, null]);
    expect(screen.getByRole('table')).not.toHaveAttribute('role');
  });
});
