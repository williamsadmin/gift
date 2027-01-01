-- Gift tables.
--
-- These live in the same Supabase project as Keeper, Fuel and To Do (one
-- login for all of them), prefixed gift_ so they sit apart from the other
-- apps' tables. Row level security means you only see lists you made or that
-- someone has shared with your email address. Safe to run more than once.

-- An occasion, e.g. Christmas 2026 or Mum's birthday.
create table if not exists gift_lists (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  owner_email text default lower(auth.jwt() ->> 'email'),
  name text not null,
  occasion_date date,
  created_at timestamptz not null default now()
);

-- A list for just one person (e.g. Mum's birthday) rather than several
-- (e.g. Christmas). It still has that one person in gift_people; the app
-- just opens straight on their presents.
alter table gift_lists add column if not exists one_person boolean not null default false;

-- Who a list is shared with, by email. They see it once they log in to Gift
-- with that email, even if they sign up after being added.
create table if not exists gift_list_members (
  id uuid primary key default gen_random_uuid(),
  list_id uuid not null references gift_lists(id) on delete cascade,
  email text not null check (email = lower(email)),
  added_by uuid default auth.uid(),
  created_at timestamptz not null default now(),
  unique (list_id, email)
);

-- People you're buying for on a list, each with an optional budget.
-- added_by records who added them (for colour coding later).
create table if not exists gift_people (
  id uuid primary key default gen_random_uuid(),
  list_id uuid not null references gift_lists(id) on delete cascade,
  name text not null,
  budget numeric,
  notes text,
  added_by uuid default auth.uid(),
  added_by_email text default lower(auth.jwt() ->> 'email'),
  created_at timestamptz not null default now()
);

-- Ticked once everything is sorted for that person; they then move to the
-- Done section at the bottom of the list.
alter table gift_people add column if not exists done boolean not null default false;

-- Presents for a person. Each price comes off that person's budget.
create table if not exists gift_items (
  id uuid primary key default gen_random_uuid(),
  list_id uuid not null references gift_lists(id) on delete cascade,
  person_id uuid not null references gift_people(id) on delete cascade,
  name text not null,
  price numeric,
  bought boolean not null default false,
  link text,
  notes text,
  added_by uuid default auth.uid(),
  added_by_email text default lower(auth.jwt() ->> 'email'),
  created_at timestamptz not null default now()
);

-- Progress on each present, ticked off separately.
alter table gift_items add column if not exists wrapped boolean not null default false;
alter table gift_items add column if not exists delivered boolean not null default false;

create index if not exists gift_people_list_idx on gift_people (list_id);
create index if not exists gift_items_person_idx on gift_items (person_id);
create index if not exists gift_list_members_email_idx on gift_list_members (email);

-- Whether the logged-in user can see a list: they made it, or it's shared
-- with their email. Runs with the definer's rights so the policies below
-- don't go round in circles checking each other.
create or replace function gift_can_access(p_list uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from gift_lists l where l.id = p_list and l.owner_id = auth.uid())
      or exists (select 1 from gift_list_members m
                 where m.list_id = p_list and m.email = lower(coalesce(auth.jwt() ->> 'email', '')));
$$;
revoke all on function gift_can_access(uuid) from public;
grant execute on function gift_can_access(uuid) to authenticated;

alter table gift_lists enable row level security;
alter table gift_list_members enable row level security;
alter table gift_people enable row level security;
alter table gift_items enable row level security;

-- Lists: everyone it's shared with can see it; only the owner can rename,
-- delete or create one.
drop policy if exists "gift_lists read" on gift_lists;
-- The owner check comes first so a list you've just created can be read
-- back straight away (the function can't see a row mid-insert).
create policy "gift_lists read" on gift_lists for select using (owner_id = auth.uid() or gift_can_access(id));
drop policy if exists "gift_lists insert" on gift_lists;
create policy "gift_lists insert" on gift_lists for insert with check (owner_id = auth.uid());
drop policy if exists "gift_lists owner update" on gift_lists;
create policy "gift_lists owner update" on gift_lists for update using (owner_id = auth.uid()) with check (owner_id = auth.uid());
drop policy if exists "gift_lists owner delete" on gift_lists;
create policy "gift_lists owner delete" on gift_lists for delete using (owner_id = auth.uid());

-- Sharing: everyone on a list can see who it's shared with; only the owner
-- can add people; the owner can remove anyone, and anyone can remove
-- themselves (leave the list).
drop policy if exists "gift_list_members read" on gift_list_members;
create policy "gift_list_members read" on gift_list_members for select using (gift_can_access(list_id));
drop policy if exists "gift_list_members owner insert" on gift_list_members;
create policy "gift_list_members owner insert" on gift_list_members for insert
  with check (exists (select 1 from gift_lists l where l.id = list_id and l.owner_id = auth.uid()));
drop policy if exists "gift_list_members remove" on gift_list_members;
create policy "gift_list_members remove" on gift_list_members for delete using (
  exists (select 1 from gift_lists l where l.id = list_id and l.owner_id = auth.uid())
  or email = lower(coalesce(auth.jwt() ->> 'email', ''))
);

-- People and presents: anyone on the list can add, change and remove them.
drop policy if exists "gift_people shared" on gift_people;
create policy "gift_people shared" on gift_people for all
  using (gift_can_access(list_id)) with check (gift_can_access(list_id));
drop policy if exists "gift_items shared" on gift_items;
create policy "gift_items shared" on gift_items for all
  using (gift_can_access(list_id))
  with check (
    gift_can_access(list_id)
    and exists (select 1 from gift_people p where p.id = gift_items.person_id and p.list_id = gift_items.list_id)
  );

notify pgrst, 'reload schema';
