import { useAuth0 } from "@auth0/auth0-react";
import { Avatar, Button, Tag } from "antd";
import { Link, NavLink } from "react-router-dom";
import { useTeam } from "../lib/session";
import { Logo } from "./Logo";

function initials(name?: string): string {
  if (!name) return "?";
  return name
    .split(" ")
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join("");
}

export function Navbar() {
  const { user, logout } = useAuth0();
  const team = useTeam();

  return (
    <header className="navbar">
      <div className="navbar-inner">
        <Link to="/" className="brand">
          <Logo />
          <span>
            <strong style={{ fontWeight: 800 }}>Vuln</strong>Tracker
          </span>
        </Link>
        <nav aria-label="Principal" className="navbar-links">
          <NavLink to="/" end>
            Resumen
          </NavLink>
          <NavLink to="/corregidas">Corregidas</NavLink>
        </nav>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          {team && (
            <Tag bordered={false} style={{ background: "rgba(0,0,0,0.08)", borderRadius: 16, padding: "4px 12px", margin: 0 }}>
              Equipo <strong>{team}</strong>
            </Tag>
          )}
          <Avatar style={{ background: "#333333", color: "#FFE600", fontWeight: 800 }}>{initials(user?.name)}</Avatar>
          <Button type="text" onClick={() => logout({ logoutParams: { returnTo: window.location.origin } })}>
            Salir
          </Button>
        </div>
      </div>
    </header>
  );
}
