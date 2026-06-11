import React from "react";
import { createRoot } from "react-dom/client";
import "@tabler/icons-webfont/dist/tabler-icons.min.css";
import PhishGuard from "../PhishGuard-Pro.jsx";

import "./styles.css";

createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <PhishGuard />
  </React.StrictMode>
);
