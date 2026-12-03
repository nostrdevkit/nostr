// Copyright (c) 2022-2023 Yuki Kishimoto
// Copyright (c) 2023-2025 Rust Nostr Developers
// Distributed under the MIT software license

//! NIP34: git stuff
//!
//! <https://github.com/nostr-protocol/nips/blob/master/34.md>

#![allow(clippy::wrong_self_convention)]

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use bitcoin_hashes::sha1::Hash as Sha1Hash;

use super::nip01::Coordinate;
use super::nip22::Nip22Tag;
use super::util::{
    missing_tag_kind, missing_value, take_and_parse_from_str, take_string, unknown_tag,
};
use crate::error::{Error, ErrorKind};
use crate::event::{
    EventBuilder, EventId, IntoEventBuilder, Kind, Tag, impl_tag_codec_conversions,
};
use crate::key::PublicKey;
use crate::types::url::Url;
use crate::types::{RelayUrl, Timestamp};

const EUC: &str = "euc";
const APPLIED_AS_COMMITS: &str = "applied-as-commits";
const BRANCH_NAME: &str = "branch-name";
const CLONE: &str = "clone";
const COMMIT: &str = "commit";
const COMMIT_PGP_SIG: &str = "commit-pgp-sig";
const COMMITTER: &str = "committer";
const CURRENT_COMMIT: &str = "c";
const DESCRIPTION: &str = "description";
const GRASP: &str = "g";
const HEAD: &str = "HEAD";
const MAINTAINERS: &str = "maintainers";
const MERGE_BASE: &str = "merge-base";
const MERGE_COMMIT: &str = "merge-commit";
const NAME: &str = "name";
const PARENT_COMMIT: &str = "parent-commit";
const REFERENCE: &str = "r";
const REFS_HEADS: &str = "refs/heads/";
const REFS_TAGS: &str = "refs/tags/";
const SUBJECT: &str = "subject";
const WEB: &str = "web";
const RELAYS: &str = "relays";

/// Standardized NIP-34 tags
///
/// <https://github.com/nostr-protocol/nips/blob/master/34.md>
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Nip34Tag {
    /// `applied-as-commits` tag
    AppliedAsCommits(Vec<Sha1Hash>),
    /// `branch-name` tag
    BranchName(String),
    /// `clone` tag
    Clone(Vec<Url>),
    /// `commit` tag
    Commit(Sha1Hash),
    /// `commit-pgp-sig` tag
    CommitPgpSig(String),
    /// `committer` tag
    Committer {
        /// Name
        name: String,
        /// Email
        email: String,
        /// Timestamp
        timestamp: Timestamp,
        /// Timezone offset in minutes
        offset_minutes: i32,
    },
    /// `c` tag
    CurrentCommit(Sha1Hash),
    /// `description` tag
    Description(String),
    /// `r` tag with `euc` marker
    EarliestUniqueCommitId(Sha1Hash),
    /// `g` tag
    Grasp(RelayUrl),
    /// `HEAD` tag
    Head(String),
    /// `maintainers` tag
    Maintainers(Vec<PublicKey>),
    /// `merge-base` tag
    MergeBase(Sha1Hash),
    /// `merge-commit` tag
    MergeCommit(Sha1Hash),
    /// `name` tag
    Name(String),
    /// `parent-commit` tag
    ParentCommit(Sha1Hash),
    /// `r` tag
    Reference(Sha1Hash),
    /// `refs/heads/<branch>` tag
    RefHead {
        /// Branch name
        branch: String,
        /// Commit ID
        commit: Sha1Hash,
    },
    /// `refs/tags/<tag>` tag
    RefTag {
        /// Tag name
        name: String,
        /// Commit ID
        commit: Sha1Hash,
    },
    /// `relays` tag
    Relays(Vec<RelayUrl>),
    /// `subject` tag
    Subject(String),
    /// `web` tag
    Web(Vec<Url>),
}

impl_tag_codec_conversions! {
    Nip34Tag,
    fn parse(tag) {
        let mut iter = tag.into_iter();
        let kind: S = iter.next().ok_or(missing_tag_kind())?;
        let kind: &str = kind.as_ref();

        match kind {
            APPLIED_AS_COMMITS => Ok(Self::AppliedAsCommits(parse_commit_list(iter)?)),
            BRANCH_NAME => Ok(Self::BranchName(take_string(&mut iter, "branch name")?)),
            CLONE => Ok(Self::Clone(parse_url_list(iter)?)),
            COMMIT => {
                let commit: Sha1Hash = take_and_parse_from_str(&mut iter, "commit ID")?;
                Ok(Self::Commit(commit))
            }
            COMMIT_PGP_SIG => Ok(Self::CommitPgpSig(take_string(
                &mut iter,
                "commit pgp signature",
            )?)),
            COMMITTER => {
                let name: String = iter
                    .next()
                    .map(|value| value.as_ref().to_string())
                    .unwrap_or_default();
                let email: String = iter
                    .next()
                    .map(|value| value.as_ref().to_string())
                    .unwrap_or_default();
                let timestamp: Timestamp =
                    take_and_parse_from_str(&mut iter, "committer timestamp")?;
                let offset_minutes: i32 = take_and_parse_from_str(&mut iter, "committer offset")?;

                Ok(Self::Committer {
                    name,
                    email,
                    timestamp,
                    offset_minutes,
                })
            }
            CURRENT_COMMIT => {
                let commit: Sha1Hash = take_and_parse_from_str(&mut iter, "current commit ID")?;
                Ok(Self::CurrentCommit(commit))
            }
            DESCRIPTION => Ok(Self::Description(take_string(&mut iter, "description")?)),
            GRASP => {
                let relay: RelayUrl = take_and_parse_from_str(&mut iter, "grasp relay URL")?;
                Ok(Self::Grasp(relay))
            }
            HEAD => {
                let head: S = iter.next().ok_or(missing_value("head"))?;
                let branch: &str =
                    head.as_ref()
                        .strip_prefix("ref: refs/heads/")
                        .ok_or_else(|| {
                            Error::with_static_message(ErrorKind::Invalid, "invalid head tag")
                        })?;
                Ok(Self::Head(branch.to_string()))
            }
            MAINTAINERS => Ok(Self::Maintainers(parse_public_keys(iter)?)),
            MERGE_BASE => {
                let commit: Sha1Hash = take_and_parse_from_str(&mut iter, "merge base")?;
                Ok(Self::MergeBase(commit))
            }
            MERGE_COMMIT => {
                let commit: Sha1Hash = take_and_parse_from_str(&mut iter, "merge commit ID")?;
                Ok(Self::MergeCommit(commit))
            }
            NAME => Ok(Self::Name(take_string(&mut iter, "name")?)),
            PARENT_COMMIT => {
                let commit: Sha1Hash = take_and_parse_from_str(&mut iter, "parent commit ID")?;
                Ok(Self::ParentCommit(commit))
            }
            REFERENCE => {
                let commit: Sha1Hash = take_and_parse_from_str(&mut iter, "reference commit ID")?;
                match iter.next() {
                    Some(marker) if marker.as_ref() == EUC => {
                        Ok(Self::EarliestUniqueCommitId(commit))
                    }
                    Some(_) => Err(unknown_tag()),
                    None => Ok(Self::Reference(commit)),
                }
            }
            SUBJECT => Ok(Self::Subject(take_string(&mut iter, "subject")?)),
            WEB => Ok(Self::Web(parse_url_list(iter)?)),
            RELAYS => Ok(Self::Relays(parse_relay_urls(iter)?)),
            _ => {
                if let Some(branch) = kind.strip_prefix(REFS_HEADS) {
                    let commit: S = iter.next().ok_or(missing_value("commit id"))?;
                    Ok(Self::RefHead {
                        branch: branch.to_string(),
                        commit: Sha1Hash::from_str(commit.as_ref())
                            .map_err(Error::malformed_display)?,
                    })
                } else if let Some(name) = kind.strip_prefix(REFS_TAGS) {
                    let commit: S = iter.next().ok_or(missing_value("commit id"))?;
                    Ok(Self::RefTag {
                        name: name.to_string(),
                        commit: Sha1Hash::from_str(commit.as_ref())
                            .map_err(Error::malformed_display)?,
                    })
                } else {
                    Err(unknown_tag())
                }
            }
        }
    }

    fn to_tag(&self) {
        match self {
            Self::AppliedAsCommits(commits) => {
                let mut tag: Vec<String> = Vec::with_capacity(1 + commits.len());
                tag.push(String::from(APPLIED_AS_COMMITS));
                tag.extend(commits.iter().map(ToString::to_string));
                Tag::new(tag)
            }
            Self::BranchName(name) => Tag::new(vec![String::from(BRANCH_NAME), name.clone()]),
            Self::Clone(urls) => {
                let mut tag: Vec<String> = Vec::with_capacity(1 + urls.len());
                tag.push(String::from(CLONE));
                tag.extend(urls.iter().map(ToString::to_string));
                Tag::new(tag)
            }
            Self::Commit(commit) => Tag::new(vec![String::from(COMMIT), commit.to_string()]),
            Self::CommitPgpSig(signature) => {
                Tag::new(vec![String::from(COMMIT_PGP_SIG), signature.clone()])
            }
            Self::Committer {
                name,
                email,
                timestamp,
                offset_minutes,
            } => Tag::new(vec![
                String::from(COMMITTER),
                name.clone(),
                email.clone(),
                timestamp.to_string(),
                offset_minutes.to_string(),
            ]),
            Self::CurrentCommit(commit) => {
                Tag::new(vec![String::from(CURRENT_COMMIT), commit.to_string()])
            }
            Self::Description(description) => {
                Tag::new(vec![String::from(DESCRIPTION), description.clone()])
            }
            Self::EarliestUniqueCommitId(commit) => Tag::new(vec![
                String::from(REFERENCE),
                commit.to_string(),
                String::from(EUC),
            ]),
            Self::Grasp(relay) => Tag::new(vec![String::from(GRASP), relay.to_string()]),
            Self::Head(branch) => Tag::new(vec![
                String::from(HEAD),
                format!("ref: refs/heads/{branch}"),
            ]),
            Self::Maintainers(public_keys) => {
                let mut tag: Vec<String> = Vec::with_capacity(1 + public_keys.len());
                tag.push(String::from(MAINTAINERS));
                tag.extend(public_keys.iter().map(ToString::to_string));
                Tag::new(tag)
            }
            Self::MergeBase(commit) => Tag::new(vec![String::from(MERGE_BASE), commit.to_string()]),
            Self::MergeCommit(commit) => {
                Tag::new(vec![String::from(MERGE_COMMIT), commit.to_string()])
            }
            Self::Name(name) => Tag::new(vec![String::from(NAME), name.clone()]),
            Self::ParentCommit(commit) => {
                Tag::new(vec![String::from(PARENT_COMMIT), commit.to_string()])
            }
            Self::Reference(commit) => Tag::new(vec![String::from(REFERENCE), commit.to_string()]),
            Self::RefHead { branch, commit } => {
                Tag::new(vec![format!("{REFS_HEADS}{branch}"), commit.to_string()])
            }
            Self::RefTag { name, commit } => {
                Tag::new(vec![format!("{REFS_TAGS}{name}"), commit.to_string()])
            }
            Self::Relays(relays) => {
                let mut tag: Vec<String> = Vec::with_capacity(1 + relays.len());
                tag.push(String::from(RELAYS));
                tag.extend(relays.iter().map(ToString::to_string));
                Tag::new(tag)
            }
            Self::Subject(subject) => Tag::new(vec![String::from(SUBJECT), subject.clone()]),
            Self::Web(urls) => {
                let mut tag: Vec<String> = Vec::with_capacity(1 + urls.len());
                tag.push(String::from(WEB));
                tag.extend(urls.iter().map(ToString::to_string));
                Tag::new(tag)
            }
        }
    }
}

fn parse_commit_list<I, S>(iter: I) -> Result<Vec<Sha1Hash>, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let values: Vec<Sha1Hash> = iter
        .into_iter()
        .map(|value| Sha1Hash::from_str(value.as_ref()))
        .collect::<Result<_, _>>()
        .map_err(Error::malformed_display)?;

    if values.is_empty() {
        return Err(missing_value("commits"));
    }

    Ok(values)
}

fn parse_public_keys<I, S>(iter: I) -> Result<Vec<PublicKey>, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let values: Vec<PublicKey> = iter
        .into_iter()
        .map(|value| PublicKey::from_hex(value.as_ref()))
        .collect::<Result<_, _>>()?;

    if values.is_empty() {
        return Err(missing_value("public keys"));
    }

    Ok(values)
}

fn parse_relay_urls<I, S>(iter: I) -> Result<Vec<RelayUrl>, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let values: Vec<RelayUrl> = iter
        .into_iter()
        .map(|value| RelayUrl::parse(value.as_ref()))
        .collect::<Result<_, _>>()?;

    if values.is_empty() {
        return Err(missing_value("relay URLs"));
    }

    Ok(values)
}

fn parse_url_list<I, S>(iter: I) -> Result<Vec<Url>, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let values: Vec<Url> = iter
        .into_iter()
        .map(|value| Url::parse(value.as_ref()))
        .collect::<Result<_, _>>()
        .map_err(Error::malformed)?;

    if values.is_empty() {
        return Err(missing_value("URLs"));
    }

    Ok(values)
}

/// Git Repository Announcement
///
/// Git repositories are hosted in Git-enabled servers, but their existence can be announced using Nostr events,
/// as well as their willingness to receive patches, bug reports and comments in general.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitRepositoryAnnouncement {
    /// Repository ID (usually kebab-case short name)
    pub id: String,
    /// Human-readable project name
    pub name: Option<String>,
    /// Brief human-readable project description
    pub description: Option<String>,
    /// Webpage urls, if the git server being used provides such a thing
    pub web: Vec<Url>,
    /// Urls for git-cloning
    pub clone: Vec<Url>,
    /// Relays that this repository will monitor for patches and issues
    pub relays: Vec<RelayUrl>,
    /// Earliest unique commit ID
    ///
    /// `euc` marker should be the commit ID of the earliest unique commit of this repo,
    /// made to identify it among forks and group it with other repositories hosted elsewhere that may represent essentially the same project.
    /// In most cases it will be the root commit of a repository.
    /// In case of a permanent fork between two projects, then the first commit after the fork should be used.
    pub euc: Option<Sha1Hash>,
    /// Other recognized maintainers
    pub maintainers: Vec<PublicKey>,
}

impl IntoEventBuilder for GitRepositoryAnnouncement {
    fn into_event_builder(self) -> EventBuilder {
        let mut tags: Vec<Tag> = Vec::with_capacity(1);

        // Add repo ID
        tags.push(Tag::identifier(self.id));

        // Add name
        if let Some(name) = self.name {
            tags.push(Nip34Tag::Name(name).to_tag());
        }

        // Add description
        if let Some(description) = self.description {
            tags.push(Nip34Tag::Description(description).to_tag());
        }

        // Add web
        if !self.web.is_empty() {
            tags.push(Nip34Tag::Web(self.web).to_tag());
        }

        // Add clone
        if !self.clone.is_empty() {
            tags.push(Nip34Tag::Clone(self.clone).to_tag());
        }

        // Add relays
        if !self.relays.is_empty() {
            tags.push(Nip34Tag::Relays(self.relays).to_tag());
        }

        // Add EUC
        if let Some(commit) = self.euc {
            tags.push(Nip34Tag::EarliestUniqueCommitId(commit).to_tag());
        }

        // Add maintainers
        if !self.maintainers.is_empty() {
            tags.push(Nip34Tag::Maintainers(self.maintainers).to_tag());
        }

        // Build
        EventBuilder::new(Kind::GitRepoAnnouncement).tags(tags)
    }
}

/// Git Issue
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitIssue {
    /// The repository address
    pub repository: Coordinate,
    /// The issue content (markdown)
    pub content: String,
    /// Subject
    pub subject: Option<String>,
    /// Labels
    pub labels: Vec<String>,
}

impl IntoEventBuilder for GitIssue {
    /// Based on <https://github.com/nostr-protocol/nips/blob/ea36ec9ed7596e49bf7f217b05954c1fecacad88/34.md> revision.
    fn into_event_builder(self) -> EventBuilder {
        let owner_public_key: PublicKey = self.repository.public_key;

        let mut tags: Vec<Tag> = Vec::with_capacity(2);

        // Add coordinate
        tags.push(Tag::coordinate(self.repository, None));

        // Add owner public key
        tags.push(Tag::public_key(owner_public_key));

        // Add subject
        if let Some(subject) = self.subject {
            tags.push(Nip34Tag::Subject(subject).to_tag());
        }

        // Add labels
        tags.extend(self.labels.into_iter().map(Tag::hashtag));

        // Build
        EventBuilder::new(Kind::GitIssue)
            .content(self.content)
            .tags(tags)
    }
}

/// Git Patch Committer
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitPatchCommitter {
    /// Name
    pub name: Option<String>,
    /// Email
    pub email: Option<String>,
    /// Timestamp
    pub timestamp: Timestamp,
    /// Timezone offset in minutes
    pub offset_minutes: i32,
}

/// Git Patch Content
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GitPatchContent {
    /// Cover letter
    CoverLetter {
        /// Title
        title: String,
        /// Description
        description: String,
        /// Last commit
        last_commit: Sha1Hash,
        /// Number of commits
        commits_len: usize,
    },
    /// Patch
    Patch {
        /// Patch content
        content: String,
        /// Commit hash
        commit: Sha1Hash,
        /// Parent commit
        parent_commit: Sha1Hash,
        /// PGP signature of commit
        commit_pgp_sig: Option<String>,
        /// Committer
        committer: GitPatchCommitter,
    },
}

impl fmt::Display for GitPatchContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CoverLetter {
                title,
                description,
                last_commit,
                commits_len,
            } => {
                write!(
                    f,
                    "From {last_commit} Mon Sep 17 00:00:00 2001\nSubject: [PATCH 0/{commits_len}] {title}\n\n{description}"
                )
            }
            Self::Patch { content, .. } => write!(f, "{content}"),
        }
    }
}

/// Git Patch
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitPatch {
    /// Repository ID
    pub repository: Coordinate,
    /// Patch
    pub content: GitPatchContent,
    /// Earliest unique commit ID of repo
    pub euc: Sha1Hash,
    /// Labels
    pub labels: Vec<String>,
}

impl IntoEventBuilder for GitPatch {
    fn into_event_builder(self) -> EventBuilder {
        let owner_public_key: PublicKey = self.repository.public_key;

        let mut tags: Vec<Tag> = Vec::with_capacity(3);

        // Push coordinate
        tags.push(Tag::coordinate(self.repository, None));

        // Tag repo owner
        tags.push(Tag::public_key(owner_public_key));

        // Add EUC (without `euc` marker)
        tags.push(Nip34Tag::Reference(self.euc).to_tag());

        // Serialize content to string (used later)
        let content: String = self.content.to_string();

        // Handle patch content
        match self.content {
            GitPatchContent::CoverLetter { .. } => {
                // Add cover letter hashtag
                tags.push(Tag::hashtag("cover-letter"));
            }
            GitPatchContent::Patch {
                commit,
                parent_commit,
                commit_pgp_sig,
                committer,
                ..
            } => {
                tags.reserve_exact(5);
                tags.push(Nip34Tag::Reference(commit).to_tag());
                tags.push(Nip34Tag::Commit(commit).to_tag());
                tags.push(Nip34Tag::ParentCommit(parent_commit).to_tag());
                tags.push(Nip34Tag::CommitPgpSig(commit_pgp_sig.unwrap_or_default()).to_tag());
                tags.push(
                    Nip34Tag::Committer {
                        name: committer.name.unwrap_or_default(),
                        email: committer.email.unwrap_or_default(),
                        timestamp: committer.timestamp,
                        offset_minutes: committer.offset_minutes,
                    }
                    .to_tag(),
                );
            }
        }

        // Add labels
        tags.extend(self.labels.into_iter().map(Tag::hashtag));

        // Build
        EventBuilder::new(Kind::GitPatch)
            .content(content)
            .tags(tags)
    }
}

/// Git Pull Request
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitPullRequest {
    /// Repository coordinate
    pub repository: Coordinate,
    /// Pull request content (markdown)
    pub content: String,
    /// Subject
    pub subject: Option<String>,
    /// Labels
    pub labels: Vec<String>,
    /// Current commit ID (tip of the PR branch)
    pub current_commit: Sha1Hash,
    /// Git clone URLs where commit can be downloaded
    pub clone: Vec<Url>,
    /// Recommended branch name
    pub branch_name: Option<String>,
    /// Optional root patch event ID (indicates PR is a revision of an existing patch)
    pub root_patch_event: Option<EventId>,
    /// Merge base commit (the most recent common ancestor with the target branch)
    pub merge_base: Option<Sha1Hash>,
}

impl IntoEventBuilder for GitPullRequest {
    fn into_event_builder(self) -> EventBuilder {
        let owner_public_key: PublicKey = self.repository.public_key;

        // Calculate capacity: 2 required + up to 6 optional + labels
        let capacity = 2 + 6 + self.labels.len();
        let mut tags: Vec<Tag> = Vec::with_capacity(capacity);

        // Add coordinate
        tags.push(Tag::coordinate(self.repository, None));

        // Add repository owner public key
        tags.push(Tag::public_key(owner_public_key));

        // Add subject
        if let Some(subject) = self.subject {
            tags.push(Nip34Tag::Subject(subject).to_tag());
        }

        // Add labels
        tags.extend(self.labels.into_iter().map(Tag::hashtag));

        // Add current commit
        tags.push(Nip34Tag::CurrentCommit(self.current_commit).to_tag());

        // Add clone URLs
        if !self.clone.is_empty() {
            tags.push(Nip34Tag::Clone(self.clone).to_tag());
        }

        // Add branch name
        if let Some(branch_name) = self.branch_name {
            tags.push(Nip34Tag::BranchName(branch_name).to_tag());
        }

        // Add root patch event (if this is a revision)
        if let Some(root_patch) = self.root_patch_event {
            tags.push(Tag::event(root_patch));
        }

        // Add merge base
        if let Some(merge_base) = self.merge_base {
            tags.push(Nip34Tag::MergeBase(merge_base).to_tag());
        }

        // Build
        EventBuilder::new(Kind::GitPullRequest)
            .content(self.content)
            .tags(tags)
    }
}

/// Git Pull Request Update
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitPullRequestUpdate {
    /// Repository coordinate
    pub repository: Coordinate,
    /// The pull request event ID being updated
    pub pull_request_event: EventId,
    /// The pull request author
    pub pull_request_author: PublicKey,
    /// Updated current commit ID
    pub current_commit: Sha1Hash,
    /// Git clone URLs where commit can be downloaded
    pub clone: Vec<Url>,
    /// Merge base commit (the most recent common ancestor with the target branch)
    pub merge_base: Option<Sha1Hash>,
}

impl IntoEventBuilder for GitPullRequestUpdate {
    fn into_event_builder(self) -> EventBuilder {
        let owner_public_key: PublicKey = self.repository.public_key;

        // Calculate capacity: 5 required + 2 optional
        let mut tags: Vec<Tag> = Vec::with_capacity(7);

        // Add coordinate
        tags.push(Tag::coordinate(self.repository, None));

        // Add repository owner public key
        tags.push(Tag::public_key(owner_public_key));

        // Add NIP-22 tags for the pull request being updated
        tags.push(
            Nip22Tag::Event {
                id: self.pull_request_event,
                relay_hint: None,
                public_key: None,
                uppercase: true,
            }
            .to_tag(),
        );
        tags.push(
            Nip22Tag::PublicKey {
                public_key: self.pull_request_author,
                relay_hint: None,
                uppercase: true,
            }
            .to_tag(),
        );

        // Add updated current commit
        tags.push(Nip34Tag::CurrentCommit(self.current_commit).to_tag());

        // Add clone URLs
        if !self.clone.is_empty() {
            tags.push(Nip34Tag::Clone(self.clone).to_tag());
        }

        // Add merge base
        if let Some(merge_base) = self.merge_base {
            tags.push(Nip34Tag::MergeBase(merge_base).to_tag());
        }

        // Build
        EventBuilder::new(Kind::GitPullRequestUpdate).tags(tags)
    }
}

/// Git User Grasp List
///
/// List of grasp servers the user generally wishes to use for NIP-34 related activity
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitUserGraspList {
    /// Grasp service websocket URLs in order of preference
    pub grasp_servers: Vec<RelayUrl>,
}

impl IntoEventBuilder for GitUserGraspList {
    fn into_event_builder(self) -> EventBuilder {
        let tags: Vec<Tag> = self
            .grasp_servers
            .into_iter()
            .map(|url| Nip34Tag::Grasp(url).to_tag())
            .collect();

        EventBuilder::new(Kind::GitUserGraspList).tags(tags)
    }
}

#[cfg(all(test, feature = "std", feature = "os-rng"))]
mod tests {
    use core::str::FromStr;

    use super::*;
    use crate::event::{Event, FinalizeEvent, Tags};
    use crate::key::Keys;

    #[test]
    fn test_git_repo_announcement() {
        let repo = GitRepositoryAnnouncement {
            id: String::from("test"),
            name: Some(String::from("Test nostr repository")),
            description: Some(String::from("Long desc")),
            web: Vec::new(),
            clone: vec![Url::parse("https://github.com/nostrdevkit/nostr.git").unwrap()],
            relays: vec![
                RelayUrl::parse("wss://example.com").unwrap(),
                RelayUrl::parse("wss://example.org").unwrap(),
            ],
            euc: Some(Sha1Hash::from_str("aa231c4c6a5777dc89b42207b499891a344add5c").unwrap()),
            maintainers: vec![
                PublicKey::parse("npub1drvpzev3syqt0kjrls50050uzf25gehpz9vgdw08hvex7e0vgfeq0eseet")
                    .unwrap(),
            ],
        };

        let keys = Keys::generate();
        let event: Event = repo.finalize(&keys).unwrap();

        assert_eq!(event.kind, Kind::GitRepoAnnouncement);
        assert!(event.content.is_empty());

        let tags = Tags::parse([
            vec!["d", "test"],
            vec!["name", "Test nostr repository"],
            vec!["description", "Long desc"],
            vec!["clone", "https://github.com/nostrdevkit/nostr.git"],
            vec!["relays", "wss://example.com", "wss://example.org"],
            vec!["r", "aa231c4c6a5777dc89b42207b499891a344add5c", "euc"],
            vec![
                "maintainers",
                "68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272",
            ],
        ])
        .unwrap();
        assert_eq!(event.tags, tags);
    }

    #[test]
    fn test_standardized_git_head_tag() {
        let tag = vec![String::from("HEAD"), String::from("ref: refs/heads/main")];
        let parsed = Nip34Tag::parse(&tag).unwrap();

        assert_eq!(parsed, Nip34Tag::Head(String::from("main")));
        assert_eq!(parsed.to_tag(), Tag::parse(tag).unwrap());
    }

    #[test]
    fn test_ref_tags_strip_prefix_once() {
        let commit = Sha1Hash::from_str("59429cfc6cb35b0a1ddace73b5a5c5ed57b8f5ca").unwrap();

        let head = Nip34Tag::RefHead {
            branch: String::from("refs/heads/main"),
            commit,
        };
        assert_eq!(Nip34Tag::try_from(head.to_tag()).unwrap(), head);

        let tag = Nip34Tag::RefTag {
            name: String::from("refs/tags/v1"),
            commit,
        };
        assert_eq!(Nip34Tag::try_from(tag.to_tag()).unwrap(), tag);
    }

    #[test]
    fn test_standardized_applied_as_commits_tag() {
        let commit_1 = Sha1Hash::from_str("59429cfc6cb35b0a1ddace73b5a5c5ed57b8f5ca").unwrap();
        let commit_2 = Sha1Hash::from_str("b1fa697b5cd42fbb6ec9fef9009609200387e0b4").unwrap();
        let tag = vec![
            String::from("applied-as-commits"),
            commit_1.to_string(),
            commit_2.to_string(),
        ];
        let parsed = Nip34Tag::parse(&tag).unwrap();

        assert_eq!(parsed, Nip34Tag::AppliedAsCommits(vec![commit_1, commit_2]));
        assert_eq!(parsed.to_tag(), Tag::parse(tag).unwrap());
    }

    #[test]
    fn test_git_issue() {
        let pk =
            PublicKey::parse("npub1drvpzev3syqt0kjrls50050uzf25gehpz9vgdw08hvex7e0vgfeq0eseet")
                .unwrap();
        let repository = Coordinate::new(Kind::GitRepoAnnouncement, pk).identifier("rust-nostr");

        let repo = GitIssue {
            repository,
            content: String::from("My issue content"),
            subject: Some(String::from("My issue subject")),
            labels: vec![String::from("bug")],
        };

        let keys = Keys::generate();
        let event: Event = repo.finalize(&keys).unwrap();

        assert_eq!(event.kind, Kind::GitIssue);
        assert_eq!(event.content, "My issue content");

        let tags = Tags::parse([
            vec![
                "a",
                "30617:68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272:rust-nostr",
            ],
            vec![
                "p",
                "68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272",
            ],
            vec!["subject", "My issue subject"],
            vec!["t", "bug"],
        ])
        .unwrap();
        assert_eq!(event.tags, tags);
    }

    #[test]
    fn test_git_patch() {
        let pk =
            PublicKey::parse("npub1drvpzev3syqt0kjrls50050uzf25gehpz9vgdw08hvex7e0vgfeq0eseet")
                .unwrap();
        let repository = Coordinate::new(Kind::GitRepoAnnouncement, pk).identifier("rust-nostr");

        let repo = GitPatch {
            repository,
            content: GitPatchContent::Patch {
                content: String::from("<patch>"),
                commit: Sha1Hash::from_str("b1fa697b5cd42fbb6ec9fef9009609200387e0b4").unwrap(),
                parent_commit: Sha1Hash::from_str("c88d901b42ff8389330d6d5d4044cf1d196696f3")
                    .unwrap(),
                committer: GitPatchCommitter {
                    name: Some(String::from("Yuki Kishimoto")),
                    email: Some(String::from("yukikishimoto@protonmail.com")),
                    timestamp: Timestamp::from_secs(1739794763),
                    offset_minutes: 0,
                },
                commit_pgp_sig: None,
            },
            euc: Sha1Hash::from_str("59429cfc6cb35b0a1ddace73b5a5c5ed57b8f5ca").unwrap(),
            labels: vec![String::from("root")],
        };

        let keys = Keys::generate();
        let event: Event = repo.finalize(&keys).unwrap();

        assert_eq!(event.kind, Kind::GitPatch);
        assert_eq!(event.content, "<patch>");

        let tags = Tags::parse([
            vec![
                "a",
                "30617:68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272:rust-nostr",
            ],
            vec![
                "p",
                "68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272",
            ],
            vec!["r", "59429cfc6cb35b0a1ddace73b5a5c5ed57b8f5ca"],
            vec!["r", "b1fa697b5cd42fbb6ec9fef9009609200387e0b4"],
            vec!["commit", "b1fa697b5cd42fbb6ec9fef9009609200387e0b4"],
            vec!["parent-commit", "c88d901b42ff8389330d6d5d4044cf1d196696f3"],
            vec!["commit-pgp-sig", ""],
            vec![
                "committer",
                "Yuki Kishimoto",
                "yukikishimoto@protonmail.com",
                "1739794763",
                "0",
            ],
            vec!["t", "root"],
        ])
        .unwrap();
        assert_eq!(event.tags, tags);
    }

    #[test]
    fn test_git_pull_request_update() {
        let pk =
            PublicKey::parse("npub1drvpzev3syqt0kjrls50050uzf25gehpz9vgdw08hvex7e0vgfeq0eseet")
                .unwrap();
        let repository = Coordinate::new(Kind::GitRepoAnnouncement, pk).identifier("rust-nostr");
        let pull_request_event =
            EventId::from_hex("70b09cb6f4f6b2b8c3d2b6f0bbf8f4f6ca1d9c1df4d5f85f0dbb2a7a9c7c4f21")
                .unwrap();
        let pull_request_author =
            PublicKey::from_hex("68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272")
                .unwrap();

        let update = GitPullRequestUpdate {
            repository,
            pull_request_event,
            pull_request_author,
            current_commit: Sha1Hash::from_str("b1fa697b5cd42fbb6ec9fef9009609200387e0b4").unwrap(),
            clone: vec![Url::parse("https://github.com/nostrdevkit/nostr.git").unwrap()],
            merge_base: Some(
                Sha1Hash::from_str("c88d901b42ff8389330d6d5d4044cf1d196696f3").unwrap(),
            ),
        };

        let keys = Keys::generate();
        let event: Event = update.finalize(&keys).unwrap();

        assert_eq!(event.kind, Kind::GitPullRequestUpdate);
        assert!(event.content.is_empty());

        let tags = Tags::parse([
            vec![
                "a",
                "30617:68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272:rust-nostr",
            ],
            vec![
                "p",
                "68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272",
            ],
            vec![
                "E",
                "70b09cb6f4f6b2b8c3d2b6f0bbf8f4f6ca1d9c1df4d5f85f0dbb2a7a9c7c4f21",
            ],
            vec![
                "P",
                "68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272",
            ],
            vec!["c", "b1fa697b5cd42fbb6ec9fef9009609200387e0b4"],
            vec!["clone", "https://github.com/nostrdevkit/nostr.git"],
            vec!["merge-base", "c88d901b42ff8389330d6d5d4044cf1d196696f3"],
        ])
        .unwrap();
        assert_eq!(event.tags, tags);
    }
}
