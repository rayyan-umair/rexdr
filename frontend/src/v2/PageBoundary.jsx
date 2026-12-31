/**
 * rexdr - Frontend
 * v2/PageBoundary.jsx - Keeps one page's failure to that page
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-30
 * Purpose : Without a boundary, React removes the whole console when a page
 *           throws, leaving a blank screen. This shows what went wrong in
 *           the page's place and keeps the navigation working. It also
 *           covers a tab left open across an update, whose page files no
 *           longer exist on the server: reloading fetches the new ones.
 *
 * --- Part of the REXDR platform. ---
 */

import { Component } from "react";
import { ErrorNote } from "./ui";

export class PageBoundary extends Component {
  state = { error: null };

  static getDerivedStateFromError(error) {
    return { error };
  }

  // Moving to another page clears the error. (Not a React key: that would restart
  // the setup wizard at every step.)
  componentDidUpdate(previous) {
    if (this.state.error && previous.path !== this.props.path) this.setState({ error: null });
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    const outdated = /dynamically imported module|importing a module script/i.test(error.message);
    return (
      <div className="page-inner" role="alert">
        <ErrorNote
          error={outdated ? new Error("REXDR was updated since this tab was opened. Reload to continue.") : error}
          retry={() => window.location.reload()} />
      </div>
    );
  }
}
