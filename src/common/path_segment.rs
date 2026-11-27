// Copyright 2024 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Path segments.

use crate::common::as_entry::AsEntry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentType {
    Unspecified = 0,
    Up = 1,
    Down = 2,
    Core = 3,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SegmentInfo {
    /// The creation time as a Unix timestamp in seconds.
    pub timestamp: i64,
    pub segment_id: u16,
}

/// A path segment: the info of the segment and the entries of the ASes it passes, from the origin AS on.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathSegment {
    pub info: SegmentInfo,
    pub as_entries: Vec<AsEntry>,
}
