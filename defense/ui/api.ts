export async function requestJSON(path: string, credential: string, method = "GET", body?: BodyInit, json = false) {
    const headers: Record<string, string> = {Authorization: "Bearer " + credential};
    if (json) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {method, headers, body, cache: "no-store"});
    if (!response.ok) {
        const problem = await response.json().catch(() => null);
        throw Error(typeof problem?.detail === "string" ? problem.detail : "Request failed (" + response.status + ")");
    }
    return response.json();
}
