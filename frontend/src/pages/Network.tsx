import { api } from "../api";
import { Empty, Failure, Loading, Panel, useAsync } from "../components/ui";

export function Network() {
  const { data, error, loading } = useAsync(() => api.network(), []);
  if (error) return <Failure error={error} />;
  if (loading && !data) return <Loading />;
  return (
    <Panel title="Observed communication graph">
      {data?.supported ? (
        <Empty>Graph rendering is not implemented yet.</Empty>
      ) : (
        <Empty>
          <p>Not available for the current data source.</p>
          <p className="note">{data?.reason}</p>
        </Empty>
      )}
    </Panel>
  );
}
