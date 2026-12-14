import "./styles.css";
import { render } from "@solidjs/web";
import { Layout } from "./components/Layout.tsx";
import { Router } from "./router.ts";

const rootElement = document.getElementById("root");
if (rootElement === null) {
  throw new Error("Failed to mount application: missing #root element");
}

render(() => <Router>{(props) => <Layout>{props.children}</Layout>}</Router>, rootElement);
