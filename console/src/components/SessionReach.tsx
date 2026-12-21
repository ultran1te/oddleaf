import type { AlertContextResponse } from '../lib/types';

type Activity = NonNullable<AlertContextResponse['owner_activity']>;

export function SessionReach({ activity }: { activity: Activity }) {
  const { previous, owners, span_ms } = activity;
  const low = Math.min(...previous);
  const high = Math.max(...previous);
  const range = low === high ? low : low + '–' + high;
  const counts = [...previous, owners];
  const peak = Math.max(...counts);
  const seconds = Math.round(span_ms / 1000);
  const duration = span_ms < 1000 ? span_ms + ' ms'
    : span_ms < 60000 ? seconds + (seconds === 1 ? ' second' : ' seconds')
    : Math.round(span_ms / 60000) + ' min';

  return (
    <section className="session-reach" aria-label="Customer activity in retained sessions">
      <div>
        <strong>{owners} customers {span_ms > 0 ? 'in ' + duration : 'at the same time'}</strong>
        <div className="reach-caption">
          {previous.length > 0
            ? `${range} per session across the previous ${previous.length} retained ${previous.length === 1 ? 'session' : 'sessions'}`
            : 'Distinct owners on successful requests in this session'}
        </div>
      </div>
      {previous.length > 0 && (
        <div className="reach-bars" role="img" aria-label={'Customer counts, oldest first: ' + counts.join(', ')}>
          {counts.map((value, i) => (
            <span key={i} style={{ height: Math.max(3, 38 * value / peak) }}
              title={(i === previous.length ? 'Selected session' : 'Previous session') + ' · ' + value}
              className={i === previous.length && value > high ? 'rise' : undefined} />
          ))}
        </div>
      )}
    </section>
  );
}
