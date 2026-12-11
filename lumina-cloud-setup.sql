-- Lumina Study: cloud sync setup (username + password, no email)
-- Run this ONCE in Supabase: SQL Editor > New query > paste > Run.
-- What it does: creates one locked-down table and a few functions. The site never gets
-- direct table access. Notes are encrypted in the browser before upload, so this database
-- only ever holds usernames, a hashed login key, and unreadable encrypted data.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.lumina_accounts (
  username     text primary key check (username ~ '^[a-z0-9_]{3,20}$'),
  auth_hash    text not null,
  data         text,
  version      integer not null default 0,
  fails        integer not null default 0,
  locked_until timestamptz,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

alter table public.lumina_accounts enable row level security;   -- no policies = no direct access
revoke all on table public.lumina_accounts from anon, authenticated;

-- internal helper: checks the login key, counts failed tries, locks for 15 minutes after 10
create or replace function public.lumina_verify(p_user text, p_auth text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare a public.lumina_accounts;
begin
  select * into a from public.lumina_accounts where username = p_user for update;
  if not found then return 'invalid'; end if;
  if a.locked_until is not null and a.locked_until > now() then return 'locked'; end if;
  if a.auth_hash = crypt(p_auth, a.auth_hash) then
    if a.fails > 0 or a.locked_until is not null then
      update public.lumina_accounts set fails = 0, locked_until = null where username = p_user;
    end if;
    return 'ok';
  end if;
  update public.lumina_accounts
     set fails = fails + 1,
         locked_until = case when fails + 1 >= 10 then now() + interval '15 minutes' else null end
   where username = p_user;
  return 'invalid';
end $$;
revoke execute on function public.lumina_verify(text, text) from public, anon, authenticated;

create or replace function public.lumina_signup(p_user text, p_auth text)
returns json language plpgsql security definer set search_path = public, extensions as $$
begin
  if p_user is null or p_user !~ '^[a-z0-9_]{3,20}$' then return json_build_object('ok', false, 'err', 'bad_username'); end if;
  if p_auth is null or length(p_auth) < 20 then return json_build_object('ok', false, 'err', 'bad_auth'); end if;
  insert into public.lumina_accounts (username, auth_hash) values (p_user, crypt(p_auth, gen_salt('bf', 8)))
  on conflict (username) do nothing;
  if not found then return json_build_object('ok', false, 'err', 'taken'); end if;
  return json_build_object('ok', true);
end $$;

create or replace function public.lumina_pull(p_user text, p_auth text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare v text; a public.lumina_accounts;
begin
  v := public.lumina_verify(p_user, p_auth);
  if v <> 'ok' then return json_build_object('ok', false, 'err', v); end if;
  select * into a from public.lumina_accounts where username = p_user;
  return json_build_object('ok', true, 'data', a.data, 'version', a.version);
end $$;

create or replace function public.lumina_push(p_user text, p_auth text, p_data text, p_expect integer)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare v text; a public.lumina_accounts;
begin
  v := public.lumina_verify(p_user, p_auth);
  if v <> 'ok' then return json_build_object('ok', false, 'err', v); end if;
  if p_data is null or length(p_data) > 4000000 then return json_build_object('ok', false, 'err', 'too_big'); end if;
  select * into a from public.lumina_accounts where username = p_user for update;
  if a.version <> p_expect then return json_build_object('ok', false, 'err', 'stale'); end if;
  update public.lumina_accounts set data = p_data, version = version + 1, updated_at = now() where username = p_user;
  return json_build_object('ok', true, 'version', a.version + 1);
end $$;

create or replace function public.lumina_rekey(p_user text, p_auth text, p_new_auth text, p_data text, p_expect integer)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare v text; a public.lumina_accounts;
begin
  v := public.lumina_verify(p_user, p_auth);
  if v <> 'ok' then return json_build_object('ok', false, 'err', v); end if;
  if p_new_auth is null or length(p_new_auth) < 20 then return json_build_object('ok', false, 'err', 'bad_auth'); end if;
  select * into a from public.lumina_accounts where username = p_user for update;
  if a.version <> p_expect then return json_build_object('ok', false, 'err', 'stale'); end if;
  update public.lumina_accounts set auth_hash = crypt(p_new_auth, gen_salt('bf', 8)), data = p_data, version = version + 1, updated_at = now() where username = p_user;
  return json_build_object('ok', true, 'version', a.version + 1);
end $$;

create or replace function public.lumina_delete(p_user text, p_auth text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare v text;
begin
  v := public.lumina_verify(p_user, p_auth);
  if v <> 'ok' then return json_build_object('ok', false, 'err', v); end if;
  delete from public.lumina_accounts where username = p_user;
  return json_build_object('ok', true);
end $$;

grant execute on function public.lumina_signup(text, text) to anon, authenticated;
grant execute on function public.lumina_pull(text, text) to anon, authenticated;
grant execute on function public.lumina_push(text, text, text, integer) to anon, authenticated;
grant execute on function public.lumina_rekey(text, text, text, text, integer) to anon, authenticated;
grant execute on function public.lumina_delete(text, text) to anon, authenticated;
